"""Disposable SSH destination, gateway, and disconnect trigger for an emulator."""
import base64
import hashlib
import pathlib
import socket
import socketserver
import sys
import threading
import time
import paramiko

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from smoke import Web, server_loop

web = socketserver.ThreadingTCPServer(("127.0.0.1",0), Web)
threading.Thread(target=web.serve_forever,daemon=True).start()
dest = socket.create_server(("127.0.0.1",0))
jump = socket.create_server(("127.0.0.1",0))
cut = socket.create_server(("127.0.0.1",0))
dest_key, jump_key, client_key = (paramiko.RSAKey.generate(2048) for _ in range(3))
p = web.server_address[1]
active = []
threading.Thread(target=server_loop,args=(dest,dest_key,p,client_key),daemon=True).start()
threading.Thread(target=server_loop,args=(jump,jump_key,p,client_key,("destination.invalid",dest.getsockname()[1]),active),daemon=True).start()
def fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
def disconnect():
    while True:
        conn,_=cut.accept()
        with conn:
            conn.recv(1)
            for t in list(active): t.close()
threading.Thread(target=disconnect,daemon=True).start()
file = pathlib.Path(sys.argv[1])
tmp = file.with_suffix(".tmp")
tmp.write_text(f"{jump.getsockname()[1]} {dest.getsockname()[1]} {p} {cut.getsockname()[1]} {fingerprint(jump_key)} {fingerprint(dest_key)}\n")
tmp.replace(file)
while True: time.sleep(20)
