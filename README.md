# Project 21 - Police Body-Camera Footage Protection
    pip install -r requirements.txt
    python setup_keys.py
    python server.py                                  # terminal 1
    python camera.py video.mp4 --gps 32.794,34.989    # terminal 2 (any file works)
    python board.py                                   # opens clips into ./opened
    python test_security.py
To demo deletion detection: upload 3 clips, delete one line of evidence.jsonl, run board.py.

Sources: HQC-256 - PQClean code through the `pqcrypto` package; ARIA-256-GCM - OpenSSL (RFC 5794);
ECDSA / HKDF - `cryptography` package.
Limits: private keys are stored unencrypted; one camera; a clip is held in memory (about 14 MB max);
if the camera crashes after the server stored a clip but before saving its state, the two must be resynced by hand.
