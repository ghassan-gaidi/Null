#!/usr/bin/env python3
"""Independent cross-implementation check of vectors/*.json against
Python `cryptography` (second implementation of ML-KEM-1024 / ML-DSA-65).

Setup (isolated venv, nothing system-wide):
    python3 -m venv /tmp/wyche-venv && /tmp/wyche-venv/bin/pip install cryptography
Run:
    /tmp/wyche-venv/bin/python vectors/crosscheck.py

Cases asserted here (Python side):
1. ML-KEM-1024 keygen from the committed KAT seed (0x55*64) reproduces
   kyber.json's deterministic_ek_hex byte-for-byte.
2. ML-DSA-65 keygen from the committed seed (0x66*32) reproduces
   mldsa.json's vk_hex byte-for-byte.
3. Python verifies Rust's committed deterministic signatures over
   b"Null-KAT-1"/b"Null-KAT-2" with context b"Null-v2.0-handshake"
   (the context IdentityKey::sign binds — see crates/null-crypto).
4. Generates fresh ML-KEM ct+shared and an ML-DSA signature (same
   context) into vectors/crosscheck.json for the Rust side
   (`cargo xtask kat` decapsulates/verifies them unmodified).

Tampered-ciphertext decapsulation is also cross-checked: FIPS 203
implicit rejection derives a pseudorandom shared secret from the
decapsulation key + ciphertext, so both implementations must return
exactly the same bytes for a bit-flipped ct (asserted on both sides).

SLH-DSA (updates) has no second implementation available here and is
not covered.
"""

import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

CTX = b"Null-v2.0-handshake"
ROOT = Path(__file__).resolve().parent


def main() -> int:
    import cryptography

    ky = json.loads((ROOT / "kyber.json").read_text())
    md = json.loads((ROOT / "mldsa.json").read_text())

    # 1. ML-KEM keygen from seed == committed ek.
    kem = MLKEM1024PrivateKey.from_seed_bytes(bytes([0x55] * 64))
    ek = kem.public_key().public_bytes_raw()
    assert ek.hex() == ky["deterministic_ek_hex"], "ML-KEM ek mismatch"
    print("PASS mlkem keygen-from-seed == vectors/kyber.json ek")

    # 2. ML-DSA keygen from seed == committed vk.
    dsa = MLDSA65PrivateKey.from_seed_bytes(bytes([0x66] * 32))
    pub = dsa.public_key()
    assert pub.public_bytes_raw().hex() == md["vk_hex"], "ML-DSA vk mismatch"
    print("PASS mldsa keygen-from-seed == vectors/mldsa.json vk")

    # 3. Python verifies Rust's committed deterministic signatures.
    for msg, field in [(b"Null-KAT-1", "sig_null_kat_1_hex"), (b"Null-KAT-2", "sig_null_kat_2_hex")]:
        pub.verify(bytes.fromhex(md[field]), msg, CTX)
    print("PASS python verifies committed ML-DSA signatures (context-bound)")

    # 4. Python-generated artifacts for the Rust side to verify.
    # NOTE: cryptography's encapsulate() returns (shared_secret, ciphertext).
    shared, ct = kem.public_key().encapsulate()
    assert kem.decapsulate(ct) == shared
    tampered_ct = bytes([ct[0] ^ 1]) + ct[1:]
    tampered_shared = kem.decapsulate(tampered_ct)
    assert tampered_shared != shared
    msg = b"Null-crosscheck-1"
    sig = dsa.sign(msg, CTX)
    pub.verify(sig, msg, CTX)

    out = {
        "generator": "python cryptography (vectors/crosscheck.py)",
        "cryptography_version": cryptography.__version__,
        "mlkem": {
            "ct_hex": ct.hex(),
            "shared_hex": shared.hex(),
            "tampered_ct_hex": tampered_ct.hex(),
            "tampered_shared_hex": tampered_shared.hex(),
        },
        "mldsa": {"sig_hex": sig.hex(), "msg_hex": msg.hex(), "context": CTX.decode()},
    }
    (ROOT / "crosscheck.json").write_text(json.dumps(out, indent=2) + "\n")
    print("PASS python ML-KEM encapsulate + ML-DSA sign artifacts written to vectors/crosscheck.json")
    print("CROSSCHECK-PY-OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
