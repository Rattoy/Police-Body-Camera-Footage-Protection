"""Evidence server: stores encrypted clips. It has no key that can open them."""
import json, os, socket
from common import *

class Server:
    def __init__(self, store="evidence.jsonl", seen_file="seen_nonces.txt"):
        self.store, self.seen_file = store, seen_file
        self.sk, self.cam_pk = load_sk("keys/server_sig.pem"), load_pk("keys/camera_sig.pub")
        self.hqc_sk = open("keys/server_hqc.key","rb").read()
        self.seen = set(open(seen_file).read().split()) if os.path.exists(seen_file) else set()

    def head(self):
        n, h = 0, GENESIS
        if os.path.exists(self.store):
            for line in open(self.store):
                h = check_record(json.loads(line), self.cam_pk, n, h); n += 1
        return n, h

    def handle(self, conn):
        try:
            conn.settimeout(30)
            ch = server_handshake(conn, self.hqc_sk, self.sk, self.cam_pk, self.seen)
            with open(self.seen_file, "w") as f: f.write("\n".join(self.seen))
            while True:
                msg = ch.recv()
                if msg["type"] == "bye": break
                if msg["type"] == "head":
                    n, h = self.head(); ch.send({"count":n, "head":h}); continue
                try:
                    check_record(msg["record"], self.cam_pk, *self.head())
                    with open(self.store, "a") as f: f.write(canon(msg["record"]).decode() + "\n")
                    ch.send({"ok":True}); print("stored clip", msg["record"]["seq"])
                except ValueError as e:
                    ch.send({"ok":False, "error":str(e)}); print("REJECTED:", e)
        except Exception as e:
            print("REJECTED connection:", e)
        finally: conn.close()

if __name__ == "__main__":
    srv, s = Server(), socket.create_server(("127.0.0.1", 5021))
    print("Evidence server on 127.0.0.1:5021")
    while True: srv.handle(s.accept()[0])
