"""Project 21 - shared crypto: ARIA-256-GCM, HQC-256, ECDSA P-384, HKDF, framing, handshake."""
import base64, ctypes as C, ctypes.util, hashlib, hmac, json, os, struct
from pqcrypto.kem import hqc_256 as HQC          # PQClean code, via the 'pqcrypto' package
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------- ARIA-256-GCM (OpenSSL EVP through ctypes) ----------
def _libcrypto():
    for name in (ctypes.util.find_library("crypto"), "libcrypto-3.dll", "libcrypto-3-x64.dll"):
        try:
            if name: return C.CDLL(name)
        except OSError: pass
    raise RuntimeError("OpenSSL libcrypto not found")
L = _libcrypto()
P, I = C.c_void_p, C.c_int
for fn, res, args in [("EVP_CIPHER_CTX_new",P,[]), ("EVP_CIPHER_CTX_free",None,[P]),
    ("EVP_aria_256_gcm",P,[]), ("EVP_CipherInit_ex",I,[P,P,P,C.c_char_p,C.c_char_p,I]),
    ("EVP_CipherUpdate",I,[P,P,C.POINTER(I),C.c_char_p,I]),
    ("EVP_CipherFinal_ex",I,[P,P,C.POINTER(I)]), ("EVP_CIPHER_CTX_ctrl",I,[P,I,I,P])]:
    getattr(L, fn).restype, getattr(L, fn).argtypes = res, args

def _gcm(enc, key, iv, data, aad, tag=None):
    ctx, n = L.EVP_CIPHER_CTX_new(), I(0)
    def ok(r):
        if r != 1: raise ValueError("ARIA-GCM: authentication failed")
    try:
        ok(L.EVP_CipherInit_ex(ctx, L.EVP_aria_256_gcm(), None, None, None, enc))
        ok(L.EVP_CIPHER_CTX_ctrl(ctx, 0x9, len(iv), None))            # set IV length
        ok(L.EVP_CipherInit_ex(ctx, None, None, key, iv, enc))
        ok(L.EVP_CipherUpdate(ctx, None, C.byref(n), aad, len(aad)))
        out = C.create_string_buffer(len(data) + 16)
        ok(L.EVP_CipherUpdate(ctx, out, C.byref(n), data, len(data))); size = n.value
        if not enc: ok(L.EVP_CIPHER_CTX_ctrl(ctx, 0x11, 16, C.create_string_buffer(tag, 16)))
        ok(L.EVP_CipherFinal_ex(ctx, C.byref(out, size), C.byref(n)))
        if enc:
            t = C.create_string_buffer(16); ok(L.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, t))
            return out.raw[:size] + t.raw
        return out.raw[:size]
    finally: L.EVP_CIPHER_CTX_free(ctx)

def seal(key, iv, data, aad=b""): return _gcm(1, key, iv, data, aad)
def open_(key, iv, blob, aad=b""):
    if len(blob) < 16: raise ValueError("ciphertext too short")
    return _gcm(0, key, iv, blob[:-16], aad, blob[-16:])

# ---------- helpers ----------
b64 = lambda b: base64.b64encode(b).decode()
unb = base64.b64decode
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":")).encode()
H = lambda b: hashlib.sha256(b).hexdigest()
def kdf(ikm, salt, info, n=32):
    return HKDF(hashes.SHA256(), n, salt, info).derive(ikm)

# ---------- ECDSA P-384 ----------
def sign(sk, data): return b64(sk.sign(data, ec.ECDSA(hashes.SHA384())))
def verify(pk, sig, data):
    try: pk.verify(unb(sig), data, ec.ECDSA(hashes.SHA384()))
    except Exception: raise ValueError("bad or missing signature")
def load_sk(path): return ser.load_pem_private_key(open(path,"rb").read(), None)
def load_pk(path): return ser.load_pem_public_key(open(path,"rb").read())

# ---------- framing ----------
def send_frame(s, data): s.sendall(struct.pack(">I", len(data)) + data)
def _read(s, n):
    buf = b""
    while len(buf) < n:
        part = s.recv(n - len(buf))
        if not part: raise ConnectionError("connection closed")
        buf += part
    return buf
def recv_frame(s):
    n = struct.unpack(">I", _read(s, 4))[0]
    if n > 20_000_000: raise ValueError("frame too large")
    return _read(s, n)

class Channel:
    """Encrypted channel: one key per direction, nonce = message counter (replay fails)."""
    def __init__(self, s, k_send, k_recv):
        self.s, self.ks, self.kr, self.ns, self.nr = s, k_send, k_recv, 0, 0
    def pack(self, obj):
        blob = seal(self.ks, self.ns.to_bytes(12,"big"), canon(obj)); self.ns += 1
        return blob
    def send(self, obj): send_frame(self.s, self.pack(obj))
    def recv(self):
        data = open_(self.kr, self.nr.to_bytes(12,"big"), recv_frame(self.s)); self.nr += 1
        return json.loads(data)

# ---------- handshake ----------
def _keys(ss, na, nb):
    okm = kdf(ss, na + nb, b"P21 session", 128)
    return [okm[i:i+32] for i in range(0, 128, 32)]      # k_c2s, k_s2c, mac_c, mac_s
_fin = lambda k, t: hmac.new(k, hashlib.sha256(t).digest(), "sha256").digest()

def client_handshake(s, cam_sk, server_hqc_pk, server_sig_pk):
    na = os.urandom(32)
    m1 = canon({"hello":"camera-01", "na":b64(na)}); send_frame(s, m1)
    ct, ss = HQC.encaps(server_hqc_pk)
    m2 = canon({"ct":b64(ct), "sig":sign(cam_sk, m1 + ct)}); send_frame(s, m2)
    m3 = recv_frame(s); r = json.loads(m3); nb = unb(r["nb"])
    verify(server_sig_pk, r["sig"], m1 + m2 + nb)
    k1, k2, mc, ms = _keys(ss, na, nb); t = m1 + m2 + m3
    send_frame(s, _fin(mc, t))
    if not hmac.compare_digest(recv_frame(s), _fin(ms, t)): raise ValueError("bad Finished")
    return Channel(s, k1, k2)

def server_handshake(s, hqc_sk, server_sk, cam_pk, seen):
    m1 = recv_frame(s); na = unb(json.loads(m1)["na"])
    if len(na) != 32 or na.hex() in seen: raise ValueError("replayed handshake")
    m2 = recv_frame(s); r = json.loads(m2); ct = unb(r["ct"])
    verify(cam_pk, r.get("sig",""), m1 + ct)
    seen.add(na.hex())
    ss = HQC.decaps(hqc_sk, ct)
    nb = os.urandom(32)
    m3 = canon({"nb":b64(nb), "sig":sign(server_sk, m1 + m2 + nb)}); send_frame(s, m3)
    k1, k2, mc, ms = _keys(ss, na, nb); t = m1 + m2 + m3
    if not hmac.compare_digest(recv_frame(s), _fin(mc, t)): raise ValueError("bad Finished")
    send_frame(s, _fin(ms, t))
    return Channel(s, k2, k1)

# ---------- clips and hash chain ----------
GENESIS = "0" * 64
def check_record(rec, cam_pk, seq, prev):
    body = {k:v for k,v in rec.items() if k != "sig"}
    verify(cam_pk, rec.get("sig",""), canon(body))
    if rec["seq"] != seq or rec["prev"] != prev:
        raise ValueError(f"chain broken at clip {seq} (deleted, reordered or replayed)")
    return H(canon(rec))
