"""Local end-to-end harness; requires Python paramiko and Java."""
import base64
import contextlib
import hashlib
import os
import pathlib
import select
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

import paramiko

class Web(socketserver.StreamRequestHandler):
    def handle(self):
        while self.rfile.readline() not in (b"\r\n", b""):
            pass
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nTUNNELS")

class Server(paramiko.ServerInterface):
    def __init__(self, web_port, client_key, alias=None):
        self.web_port, self.client_key = web_port, client_key
        self.destination = {}
        self.alias = alias
    def get_allowed_auths(self, username):
        return "publickey,password"
    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if (username, password) == ("test", "loopback-only-test") else paramiko.AUTH_FAILED
    def check_auth_publickey(self, username, key):
        return paramiko.AUTH_SUCCESSFUL if username == "test" and key == self.client_key else paramiko.AUTH_FAILED
    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        if self.alias is not None and destination == self.alias:
            self.destination[chanid] = ("127.0.0.1", self.alias[1])
            return paramiko.OPEN_SUCCEEDED
        if destination not in (("localhost", self.web_port), ("127.0.0.1", self.web_port)):
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
        self.destination[chanid] = destination
        return paramiko.OPEN_SUCCEEDED

def relay(channel, destination):
    try:
        with socket.create_connection(destination, timeout=5) as conn:
            while True:
                ready, _, _ = select.select([channel, conn], [], [], 5)
                if not ready:
                    return
                for src in ready:
                    data = src.recv(65536)
                    if not data:
                        return
                    (conn if src is channel else channel).sendall(data)
    finally:
        with contextlib.suppress(EOFError, OSError):
            channel.close()

def server_loop(listener, hostkey, web_port, client_key, alias=None, active=None):
    def handle(conn):
        transport = paramiko.Transport(conn)
        transport.add_server_key(hostkey)
        server = Server(web_port, client_key, alias)
        if active is not None: active.append(transport)
        try:
            transport.start_server(server=server)
            while transport.is_active():
                channel = transport.accept(0.25)
                if channel:
                    threading.Thread(target=relay, args=(channel, server.destination[channel.chanid]), daemon=True).start()
        except (EOFError, OSError, paramiko.SSHException):
            pass
        finally:
            transport.close()
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=handle, args=(conn,), daemon=True).start()

def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def main(cp):
    web = socketserver.ThreadingTCPServer(("127.0.0.1",0), Web)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    listener = socket.create_server(("127.0.0.1", 0))
    key = paramiko.RSAKey.generate(2048)
    client_key = paramiko.RSAKey.generate(2048)
    web_port = web.server_address[1]
    threading.Thread(target=server_loop, args=(listener, key, web_port, client_key), daemon=True).start()
    valid = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
    base = ["java", "-cp", cp, "ir.mmgghh.sshproxy.Smoke", str(listener.getsockname()[1])]
    with tempfile.TemporaryDirectory() as d:
        path = str(pathlib.Path(d) / "key")
        client_key.write_private_key_file(path)
        for auth, extra in [("password", []), ("private key", [path])]:
            port = available_port()
            proc = subprocess.Popen(base + [valid, str(port), "probe", *extra], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                assert select.select([proc.stdout], [], [], 15)[0], "no startup result"
                line = proc.stdout.readline()
                assert "READY SOCKS5 active on 127.0.0.1:" in line, (line, proc.stderr.read())
                for proxy in ("--socks5", "--socks5-hostname"):
                    host = "127.0.0.1" if proxy == "--socks5" else "localhost"
                    body = subprocess.check_output(["curl","-fsS","--max-time","8","--noproxy","",proxy,
                                                    f"127.0.0.1:{port}",f"http://{host}:{web_port}/"])
                    assert body == b"TUNNELS", body
                with socket.create_connection(("127.0.0.1",port), timeout=3) as sock:
                    sock.sendall(b"\x05\x01\x00")
                    assert sock.recv(2) == b"\x05\x00"
                    sock.sendall(b"\x05\x03\x00\x01\x7f\x00\x00\x01\x00\x01")
                    assert sock.recv(10)[1] == 7, "UDP was not rejected"
                proc.stdin.write("\n")
                proc.stdin.flush()
                assert proc.wait(timeout=10) == 0, proc.stderr.read()
                try:
                    socket.create_connection(("127.0.0.1",port),timeout=2).close()
                    raise AssertionError("listener still open after stop")
                except ConnectionRefusedError:
                    pass
                print(f"PASS {auth}: SOCKS5 IP and remote DNS connect, UDP rejected, stop closes listener")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        with tempfile.TemporaryFile() as output:
            bad = subprocess.Popen(base + ["SHA256:" + "A" * 43, str(available_port()), "probe"],
                                    stdin=subprocess.PIPE, stdout=output, stderr=output)
            try:
                assert bad.wait(timeout=15) != 0
                output.seek(0)
                data = output.read().decode()
                assert "READY" not in data and ("HostKey" in data or "host key" in data), data
            finally:
                if bad.poll() is None:
                    bad.kill()
                    bad.wait()
        print("PASS wrong server fingerprint rejected before tunnel starts")
    diagnostics_test(base, cp, valid, client_key)
    route_test(cp, listener, key, web_port, client_key)
    ed25519_test(cp, web_port)
    listener.close()
    web.shutdown()
def diagnostics_test(base, cp, valid, client_key):
    env = dict(os.environ, DIAGNOSTICS_TEST="1")
    secret = "secret-fixture-passphrase"
    with tempfile.TemporaryDirectory() as d:
        path = str(pathlib.Path(d) / "sensitive-private-key-path")
        client_key.write_private_key_file(path, password=secret)
        other = str(pathlib.Path(d) / "unregistered-key")
        paramiko.RSAKey.generate(2048).write_private_key_file(other)
        def run(key, passphrase):
            proc = subprocess.Popen(base+[valid,str(available_port()),"probe",key,passphrase],
                text=True,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
            return proc
        for key, phrase, expected in [(path,"","Key requires a passphrase; none supplied"),
            (path,"wrong-secret-fixture","Private-key unlock failed"),
            (other,"","server rejected the public-key probe")]:
            proc = run(key,phrase)
            try:
                assert proc.wait(timeout=20)!=0
                out = proc.stdout.read()
                assert expected in out, out
                assert secret not in out and "wrong-secret-fixture" not in out and "sensitive-private-key-path" not in out
                if key == other:
                    assert "Trying publickey" in out and "Host verification passed" in out
                    assert "Server listed methods at failure: publickey,password" in out, out
            finally:
                if proc.poll() is None: proc.kill(); proc.wait()
        proc = run(path,secret)
        try:
            assert select.select([proc.stdout],[],[],20)[0]
            assert proc.stdout.readline().startswith("READY")
            proc.stdin.write("\n"); proc.stdin.flush()
            assert proc.wait(timeout=12)==0, proc.stderr.read()
            out = proc.stdout.read()
            assert "Loaded and unlocked ssh-rsa private key" in out and "Authenticated using publickey" in out, out
            assert secret not in out and "sensitive-private-key-path" not in out
        finally:
            if proc.poll() is None: proc.kill(); proc.wait()
    subprocess.check_call(["java","-cp",cp,"ir.mmgghh.sshproxy.RedactionSmoke"])
    print("PASS encrypted-key success, missing and wrong passphrase, rejected key, and redacted trace")

def route_test(cp, dest, destkey, web_port, client_key):
    gateway = socket.create_server(("127.0.0.1", 0))
    key = paramiko.RSAKey.generate(2048)
    active = []
    dest_port = dest.getsockname()[1]
    thread = threading.Thread(target=server_loop,
        args=(gateway,key,web_port,client_key,("destination.invalid",dest_port),active),daemon=True)
    thread.start()
    def fp(k):
        return "SHA256:" + base64.b64encode(hashlib.sha256(k.asbytes()).digest()).decode().rstrip("=")
    base = ["java","-cp",cp,"ir.mmgghh.sshproxy.RouteSmoke",str(gateway.getsockname()[1]),str(dest_port)]
    port = available_port()
    def check_proxy():
        out = subprocess.check_output(["curl","-fsS","--max-time","8","--noproxy","","--socks5-hostname",
            f"127.0.0.1:{port}",f"http://localhost:{web_port}/"])
        assert out == b"TUNNELS", out
    def wait_for(stream, checks, deadline=25):
        finish = time.monotonic() + deadline
        with open(stream) as f:
            found = []
            while time.monotonic() < finish:
                msg = f.readline()
                if not msg:
                    time.sleep(.025)
                    continue
                found.append(msg.strip())
                if all(any(v in line for line in found) for v in set(checks)) and found.count(f"READY SOCKS5 active on 127.0.0.1:{port}") >= checks.count("READY"):
                    return found
            raise AssertionError(found)
    with tempfile.TemporaryDirectory() as d:
        log = pathlib.Path(d) / "route.log"
        with log.open("wb") as out:
            proc = subprocess.Popen(base+[str(port),fp(key),fp(destkey),"retry"],
                stdin=subprocess.PIPE,stdout=out,stderr=out,text=True)
            try:
                lines = wait_for(log,["VERIFY Jump host","VERIFY Destination","READY"])
                assert lines[0].startswith("VERIFY Jump host") and lines[1].startswith("VERIFY Destination"), lines
                check_proxy()
                active[0].close()
                wait_for(log,["LOST","READY","READY"])
                check_proxy()
                proc.stdin.write("\n"); proc.stdin.flush()
                assert proc.wait(timeout=10) == 0, log.read_text()
            finally:
                if proc.poll() is None: proc.kill(); proc.wait()
        bad = available_port()
        proc = subprocess.Popen(base+[str(bad),fp(key),"SHA256:" + "A" * 43],stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        try:
            assert proc.wait(timeout=15) != 0
            lines = proc.stdout.read()
            assert "VERIFY Jump host" in lines and "VERIFY Destination" in lines and "READY" not in lines, lines
        finally:
            if proc.poll() is None: proc.kill(); proc.wait()
    gateway.close()
    print("PASS jump routing with independent host keys, reconnect after real drop, and destination pin rejection")

def ed25519_test(cp, web_port):
    with tempfile.TemporaryDirectory() as d:
        path = pathlib.Path(d) / "fixture-ed25519"
        secret = "ed25519-test-passphrase"
        subprocess.run(["ssh-keygen","-q","-t","ed25519","-N",secret,"-f",str(path)],check=True)
        client = paramiko.Ed25519Key.from_private_key_file(str(path), password=secret)
        def new_host(name):
            host = pathlib.Path(d) / name
            subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(host)],check=True)
            return paramiko.Ed25519Key.from_private_key_file(str(host))
        jump_key, dest_key = new_host("jump-ed25519"), new_host("dest-ed25519")
        def fp(k):
            return "SHA256:" + base64.b64encode(hashlib.sha256(k.asbytes()).digest()).decode().rstrip("=")
        with socket.create_server(("127.0.0.1",0)) as jump, socket.create_server(("127.0.0.1",0)) as dest:
            jp, dp = jump.getsockname()[1], dest.getsockname()[1]
            threading.Thread(target=server_loop,args=(jump,jump_key,web_port,client,("destination.invalid",dp)),daemon=True).start()
            threading.Thread(target=server_loop,args=(dest,dest_key,web_port,client),daemon=True).start()
            port = available_port()
            proc = subprocess.Popen(["java","-cp",cp,"ir.mmgghh.sshproxy.RouteSmoke",str(jp),str(dp),str(port),
                fp(jump_key),fp(dest_key),str(path),secret],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                assert select.select([proc.stdout],[],[],25)[0]
                line = proc.stdout.readline()
                if not line.startswith("READY"):
                    out, err = proc.communicate(timeout=10)
                    raise AssertionError((line + out,err))
                out = subprocess.check_output(["curl","-fsS","--max-time","8","--noproxy","","--socks5-hostname",
                    f"127.0.0.1:{port}",f"http://localhost:{web_port}/"])
                assert out == b"TUNNELS",out
                proc.stdin.write("\n"); proc.stdin.flush()
                assert proc.wait(timeout=12)==0,proc.stderr.read()
                trace = proc.stdout.read()
                assert "Jump host: Authenticated using publickey" in trace and "Destination: Authenticated using publickey" in trace,trace
                assert trace.count("Using bundled EdDSA signing") == 2,trace
                assert "ssh-ed25519 is unavailable" not in trace and secret not in trace,trace
            finally:
                if proc.poll() is None: proc.kill(); proc.wait()
    print("PASS encrypted Ed25519 client key, Ed25519 host keys, jump-and-destination login, and live SOCKS5 traffic")

if __name__ == "__main__":
    main(sys.argv[1])
