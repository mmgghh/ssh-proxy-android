"""Loopback-only SSH and HTTP fixtures for the Android optional SOCKS test."""
import base64
import hashlib
import pathlib
import socket
import socketserver
import sys
import threading
import time

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import paramiko
from smoke import Web, server_loop

key=paramiko.RSAKey.generate(2048)
pin="SHA256:"+base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
settings=[pin]
for _ in range(2):
    http=socketserver.ThreadingTCPServer(("127.0.0.1",0),Web)
    ssh=socket.create_server(("127.0.0.1",0))
    threading.Thread(target=http.serve_forever,daemon=True).start()
    threading.Thread(target=server_loop,args=(ssh,key,http.server_address[1],None),daemon=True).start()
    settings.extend([str(ssh.getsockname()[1]),str(http.server_address[1])])
path=pathlib.Path(sys.argv[1])
temp=path.with_suffix(".tmp")
temp.write_text("\n".join(settings)+"\n")
temp.replace(path)
while True:
    time.sleep(10)
