"""Review board: verifies the whole chain + checkpoint, then decrypts."""
import json, os
from common import *

def review(store="evidence.jsonl", checkpoint="checkpoint.json", outdir="opened"):
    cam_pk = load_pk("keys/camera_sig.pub")
    sk = open("keys/board_hqc.key","rb").read()
    recs = [json.loads(l) for l in open(store)]
    h = GENESIS
    for i, r in enumerate(recs): h = check_record(r, cam_pk, i, h)
    cp = json.load(open(checkpoint)); sig = cp.pop("sig", "")
    verify(cam_pk, sig, canon(cp))
    if (cp["count"], cp["head"]) != (len(recs), h):
        raise ValueError("chain does not match camera checkpoint (clips missing at the end?)")
    os.makedirs(outdir, exist_ok=True)
    for r in recs:
        key = kdf(HQC.decaps(sk, unb(r["kem"])), None, b"P21 clip")
        meta = {k:r[k] for k in ("camera","seq","prev","gps","time")}
        with open(f"{outdir}/clip_{r['seq']}.bin","wb") as f:
            f.write(open_(key, unb(r["iv"]), unb(r["data"]), canon(meta)))
        print(f"clip {r['seq']} OK  time={r['time']}  gps={r['gps']}")
    return len(recs)

if __name__ == "__main__":
    try: review()
    except (ValueError, OSError) as e: raise SystemExit(f"REVIEW FAILED: {e}")
