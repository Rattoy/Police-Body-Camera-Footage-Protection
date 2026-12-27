# Project 21: Police Body-Camera Footage Protection

A body camera encrypts each clip so that only the review board can open it, signs it together with its time and GPS position, and chains the clip hashes so that deletion is detected.

**Algorithms:** HQC-256 (post-quantum KEM), ARIA-256-GCM, ECDSA P-384, HKDF-SHA-256, HMAC-SHA-256.

## Files

| File | Purpose |
| --- | --- |
| `common.py` | Encryption, signatures, handshake, hash chain |
| `setup_keys.py` | Creates all keys (run once) |
| `server.py` | Evidence server: stores clips it cannot read |
| `camera.py` | Body camera: encrypts, signs and uploads a clip |
| `board.py` | Review board: verifies the chain and decrypts |
| `test_security.py` | Security tests |

## Installation

Requires Python 3. Tested on Linux only.

    pip install -r requirements.txt
    python setup_keys.py

## Running

Terminal 1 (leave it running):

    python server.py

Terminal 2. Any file can be a clip (video, text, image), up to about 14 MB. To make three test clips:

    python -c "[open(f'clip{i}.txt','w').write(f'This is body camera clip {i}') for i in (1,2,3)]"

    python camera.py clip1.txt --gps 32.794,34.989
    python camera.py clip2.txt --gps 32.795,34.990
    python camera.py clip3.txt --gps 32.796,34.991
    python board.py

## Input and output

| Program | Input | Output |
| --- | --- | --- |
| `setup_keys.py` | none | `keys/` |
| `server.py` | encrypted clips on port 5021 | `evidence.jsonl`, `seen_nonces.txt` |
| `camera.py` | a file and a GPS position | `camera_state.json`, `checkpoint.json` |
| `board.py` | `evidence.jsonl`, `checkpoint.json` | `opened/clip_0.bin`, ... |

The time is taken from the computer clock. The GPS position is typed by hand to simulate the camera's receiver.
Decrypted clips are numbered from 0. Rename `.bin` to the original extension to open them.

## Demo: detecting a deleted clip

1. Upload three clips.
2. Delete one line of `evidence.jsonl` (each line is one clip) and save.
3. Run `python board.py`. It prints `REVIEW FAILED`.

To start over, delete `evidence.jsonl`, `camera_state.json`, `checkpoint.json` and `opened/`.

## Security tests

    python test_security.py

No running server is needed. Passed tests start with `PASS`. `REJECTED` lines are expected: the server is refusing an attack.

## Limitations

- Private keys are stored unencrypted. Never commit `keys/`.
- One camera only.
- ECDSA is not quantum-resistant.
- If the camera stops after the server stored a clip but before saving its state, resynchronise by hand (or start over).

## Sources

HQC-256: PQClean code through the `pqcrypto` package. ARIA-256-GCM: OpenSSL (RFC 5794). ECDSA and HKDF: Python `cryptography` package.
