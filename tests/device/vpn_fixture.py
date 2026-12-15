"""Isolated endpoints for Android VPN routing: no third-party traffic."""
import base64, hashlib, ipaddress, pathlib, socket, socketserver, struct, sys, threading, time
import paramiko
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import smoke

allow = threading.Event()
allow.set()
active = []
class Web(smoke.Web):
    def handle(self):
        while self.rfile.readline() not in (b"\r\n", b""): pass
        self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + self.server.mark)
class DNS(socketserver.StreamRequestHandler):
    def handle(self):
        n = struct.unpack("!H",self.rfile.read(2))[0]
        q = self.rfile.read(n)
        pos = 12
        while q[pos]: pos += q[pos]+1
        end = pos+5
        a = q[:2]+b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"+q[12:end]+b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04\x0a\x00\x02\x02"
        self.wfile.write(struct.pack("!H",len(a))+a)
class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, server = self.request
        server.sendto(data,self.client_address)
class Control(socketserver.BaseRequestHandler):
    def handle(self):
        if self.request.recv(1)==b"-":
            allow.clear()
            for item in list(active): item.close()
        else: allow.set()
        self.request.sendall(b"ok")

def serve(cls,udp=False,mark=None):
    s = (socketserver.ThreadingUDPServer if udp else socketserver.ThreadingTCPServer)(("127.0.0.1",0),cls)
    if mark: s.mark=mark
    threading.Thread(target=s.serve_forever,daemon=True).start()
    return s.server_address[1]
direct=serve(Web,mark=b"DIRECT")
routed=serve(Web,mark=b"ROUTED")
dns=serve(DNS)
cut=serve(Control)
udp=serve(UDP,True)
dest=socket.create_server(("127.0.0.1",0))
jump=socket.create_server(("127.0.0.1",0))
dp=dest.getsockname()[1]
class Server(smoke.Server):
    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        if self.alias is None:
            host,port=destination
            if (port==direct and ipaddress.ip_address(host) in (ipaddress.ip_address("10.0.2.2"),ipaddress.ip_address("fd00::2"))) or (host in ("1.1.1.1","1.0.0.1") and port==53):
                self.destination[chanid]=("127.0.0.1",dns if port==53 else routed)
                return paramiko.OPEN_SUCCEEDED
        return super().check_channel_direct_tcpip_request(chanid,origin,destination)
smoke.Server = Server
class Gate:
    def accept(self):
        while True:
            c,adr=jump.accept()
            if allow.is_set(): return c,adr
            c.close()
jkey,dkey=(paramiko.RSAKey.generate(2048) for _ in range(2))
threading.Thread(target=smoke.server_loop,args=(dest,dkey,routed,None),daemon=True).start()
threading.Thread(target=smoke.server_loop,args=(Gate(),jkey,routed,None,("dest.invalid",dp),active),daemon=True).start()
def fp(k): return "SHA256:"+base64.b64encode(hashlib.sha256(k.asbytes()).digest()).decode().rstrip("=")
ready=pathlib.Path(sys.argv[1])
tmp=ready.with_suffix(".tmp")
tmp.write_text(f"{jump.getsockname()[1]} {dp} {direct} {udp} {cut} {fp(jkey)} {fp(dkey)}\n")
tmp.replace(ready)
while True: time.sleep(20)
