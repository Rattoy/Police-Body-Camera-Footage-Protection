"""Body camera: python camera.py clip.mp4 --gps 32.7940,34.9896"""
import argparse, datetime, json, os, socket
from common import *

def make_record(video, gps, seq, prev, cam_sk, board_pk):
    meta = {"camera":"camera-01", "seq":seq, "prev":prev, "gps":gps,
            "time":datetime.datetime.now(datetime.timezone.utc).isoformat()}
    kem_ct, ss = HQC.encaps(board_pk)                 # fresh secret for every clip
    iv = os.urandom(12)
    key = kdf(ss, None, b"P21 clip")
    rec = dict(meta, kem=b64(kem_ct), iv=b64(iv), data=b64(seal(key, iv, video, canon(meta))))
    rec["sig"] = sign(cam_sk, canon(rec))
    return rec

def connect(port=5021):
    return client_handshake(socket.create_connection(("127.0.0.1", port), timeout=30),
        load_sk("keys/camera_sig.pem"),
        open("keys/server_hqc.pub","rb").read(),    # pinned
        load_pk("keys/server_sig.pub"))

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("file"); ap.add_argument("--gps", required=True)
    a = ap.parse_args()
    # The camera keeps its own chain head: it never trusts the server for it.
    st = json.load(open("camera_state.json")) if os.path.exists("camera_state.json") else {"count":0,"head":GENESIS}
    sk = load_sk("keys/camera_sig.pem")
    rec = make_record(open(a.file,"rb").read(), a.gps, st["count"], st["head"], sk,
                      open("keys/board_hqc.pub","rb").read())
    ch = connect(); ch.send({"type":"clip", "record":rec}); reply = ch.recv(); ch.send({"type":"bye"})
    if not reply["ok"]: raise SystemExit("Server rejected: " + reply["error"])
    st = {"count":rec["seq"]+1, "head":H(canon(rec))}
    json.dump(st, open("camera_state.json","w"))
    cp = dict(st); cp["sig"] = sign(sk, canon(st))
    json.dump(cp, open("checkpoint.json","w"))      # given to the board when the camera is docked
    print("Uploaded clip", rec["seq"])
