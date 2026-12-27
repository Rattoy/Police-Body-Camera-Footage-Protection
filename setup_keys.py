"""Run once. In a real deployment each private key stays on its own device."""
import os
from common import *
os.makedirs("keys", exist_ok=True)
def save(name, data):
    with open(f"keys/{name}", "wb") as f: f.write(bytes(data))
for who in ("camera", "server"):
    k = ec.generate_private_key(ec.SECP384R1())
    save(f"{who}_sig.pem", k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    save(f"{who}_sig.pub", k.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
for who in ("server", "board"):
    pk, sk = HQC.keygen()
    save(f"{who}_hqc.pub", pk); save(f"{who}_hqc.key", sk)
print("Keys written to ./keys")
