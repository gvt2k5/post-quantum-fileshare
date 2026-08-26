"""
kdf.py - HKDF (HMAC-based Key Derivation Function), RFC 5869.

WHY THIS STEP EXISTS AT ALL
----------------------------
The raw output of X25519 (or ML-KEM, or the two combined in Hybrid mode)
is NOT safe to use directly as an AES key, for two reasons:

1. Structure: raw Diffie-Hellman/KEM output isn't uniformly random across
   all 256 bits - it has mathematical structure tied to the underlying
   curve/lattice. AES wants a key that looks like random noise.

2. Uniform interface: Classical mode produces 32 bytes, ML-KEM produces
   32 bytes, Hybrid produces 64 bytes (two secrets concatenated). HKDF
   normalizes all of these into exactly one clean AES-256 key regardless
   of input size or mode - this is precisely what keeps symmetric.py
   mode-agnostic (see app/crypto/__init__.py contract).

HOW HKDF WORKS (two stages)
-----------------------------
1. Extract: HMAC(salt, input_secret) -> a uniformly random "pseudorandom key"
2. Expand:  stretches/labels that PRK into the exact number of output bytes
            needed (32 bytes here, for AES-256), using an "info" string to
            bind the key to its purpose.

THE "info" PARAMETER
----------------------
info is a context string mixed into the expand step. It doesn't need to
be secret, but it should be specific to how the key will be used. Its
purpose is domain separation: even if the same raw secret were ever
reused in a different context, a different info string produces a
completely different output key. Here we bind it to this project and
to the specific mode ("classical" / "post_quantum" / "hybrid"), so keys
derived under different modes are cryptographically independent even
if (hypothetically) their raw secrets collided.

THE "salt" PARAMETER
----------------------
Per RFC 5869, salt is optional and doesn't need to be secret. We use a
fixed application-level salt for simplicity in v1 (see open question #14
in the brief) - a per-transfer random salt would be a reasonable future
improvement, and is worth mentioning as such in the report.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.crypto.params import AES_KEY_SIZE

# Fixed application-level salt. Not secret - HKDF's salt just needs to be
# consistent between sender and receiver so both derive the same key.
_APP_SALT = b"pq-file-transfer-v1-salt"


def derive_session_key(raw_secret: bytes, mode: str) -> bytes:
    """
    Derive a uniform AES-256 session key from raw key-establishment material.

    Args:
        raw_secret: bytes from X25519 (32B), ML-KEM (32B), or Hybrid
                    concatenation (64B) - HKDF handles any input length.
        mode: "classical" | "post_quantum" | "hybrid" - mixed into the
              info string for domain separation (see module docstring).

    Returns:
        32-byte AES-256 key.
    """
    info = f"pq-file-transfer-session-key-{mode}".encode()

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=_APP_SALT,
        info=info,
    )
    return hkdf.derive(raw_secret)
