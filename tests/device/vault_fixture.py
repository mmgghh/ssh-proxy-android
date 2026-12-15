"""Ephemeral loopback SSH fixture and key for Android instrumentation."""
import base64
import hashlib
import pathlib
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import paramiko

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from smoke import Web, server_loop
with tempfile.TemporaryDirectory() as work:
    k = pathlib.Path(work) / "android-fixture-ed25519"
    password = "disposable-fixture-only"
    subprocess.run(["ssh-keygen","-q","-t","ed25519","-N",password,"-f",str(k)],check=True)
    client = paramiko.Ed25519Key.from_private_key_file(str(k), password=password)
    web = socketserver.ThreadingTCPServer(("127.0.0.1",0), Web)
    threading.Thread(target=web.serve_forever,daemon=True).start()
    dest = socket.create_server(("127.0.0.1",0))
    jump = socket.create_server(("127.0.0.1",0))
    dest_key, jump_key = (paramiko.RSAKey.generate(2048) for _ in range(2))
    p = web.server_address[1]
    threading.Thread(target=server_loop,args=(dest,dest_key,p,client),daemon=True).start()
    threading.Thread(target=server_loop,args=(jump,jump_key,p,client,("destination.invalid",dest.getsockname()[1])),daemon=True).start()
    def fp(key):
        return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
    file = pathlib.Path(sys.argv[1])
    tmp = file.with_suffix(".tmp")
    tmp.write_text(f"{jump.getsockname()[1]} {dest.getsockname()[1]} {p} {fp(jump_key)} {fp(dest_key)} {base64.b64encode(k.read_bytes()).decode()} {password}\n")
    tmp.chmod(0o600)
    tmp.replace(file)
    while True: time.sleep(20)
