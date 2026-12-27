"""Security tests. Run after setup_keys.py:  python test_security.py"""
import json, os, socket, tempfile, threading
from common import *
from server import Server
from camera import make_record
from board import review

d = tempfile.mkdtemp()
srv = Server(f"{d}/ev.jsonl", f"{d}/seen.txt")
cam, spk = load_sk("keys/camera_sig.pem"), load_pk("keys/server_sig.pub")
hpk = open("keys/server_hqc.pub","rb").read()
bpk = open("keys/board_hqc.pub","rb").read()

def pair():
    a, b = socket.socketpair()
    t = threading.Thread(target=srv.handle, args=(b,), daemon=True); t.start()
    return a, t

class Tap:                      # records what the camera sends
    def __init__(self, s): self.s, self.log = s, []
    def sendall(self, x): self.log.append(x); self.s.sendall(x)
    def recv(self, n): return self.s.recv(n)

def rejected(name, fn):
    try: fn()
    except (ValueError, ConnectionError) as e: print(f"PASS  {name}: {e}"); return
    raise SystemExit(f"FAIL  {name} was accepted")

def closed(sock):               # server dropped the connection
    if sock.recv(1) == b"": raise ConnectionError("server closed the connection")

# valid session with 3 clips
a, t = pair(); tap = Tap(a); ch = client_handshake(tap, cam, hpk, spk)
h, recs = GENESIS, []
for i in range(3):
    r = make_record(f"video {i}".encode(), "32.79,34.99", i, h, cam, bpk)
    ch.send({"type":"clip","record":r}); assert ch.recv()["ok"]
    h = H(canon(r)); recs.append(r)
print("PASS  honest upload of 3 clips")

# replayed message inside the session
tap.sendall(tap.log[-1]); rejected("replayed message", lambda: closed(a)); t.join()

# replayed handshake
a, t = pair()
try:
    for frame in tap.log[:2]: a.sendall(frame)
except OSError: pass
rejected("replayed handshake", lambda: closed(a)); t.join()

# modified ciphertext on the wire
a, t = pair(); ch = client_handshake(a, cam, hpk, spk)
blob = bytearray(ch.pack({"type":"head"})); blob[0] ^= 1; send_frame(a, bytes(blob))
rejected("modified ciphertext", lambda: closed(a)); t.join()

# forged signature (wrong private key)
def forged():
    a, t = pair()
    client_handshake(a, ec.generate_private_key(ec.SECP384R1()), hpk, spk)
rejected("forged handshake signature", forged)

r = dict(recs[0]); del r["sig"]
rejected("missing clip signature", lambda: check_record(r, load_pk("keys/camera_sig.pub"), 0, GENESIS))
rejected("altered GPS", lambda: check_record(dict(recs[0], gps="0,0"), load_pk("keys/camera_sig.pub"), 0, GENESIS))

st = {"count":3, "head":h}; json.dump(dict(st, sig=sign(cam, canon(st))), open(f"{d}/cp.json","w"))
def stored(rs):
    open(f"{d}/x.jsonl","wb").write(b"".join(canon(x)+b"\n" for x in rs))
    review(f"{d}/x.jsonl", f"{d}/cp.json", f"{d}/out")
stored(recs); print("PASS  board opens the intact chain")
rejected("deleted middle clip", lambda: stored([recs[0], recs[2]]))
rejected("deleted last clip", lambda: stored(recs[:2]))
rejected("reordered clips", lambda: stored([recs[1], recs[0], recs[2]]))
