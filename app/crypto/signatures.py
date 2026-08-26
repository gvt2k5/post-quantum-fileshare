"""ML-DSA-65 adapter using pqcrypto."""
from pqcrypto.sign import ml_dsa_65
def generate_keypair(): return ml_dsa_65.keygen()
def sign(secret_key: bytes, message: bytes) -> bytes: return ml_dsa_65.sign(secret_key, message)
def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try: ml_dsa_65.verify(public_key, message, signature); return True
    except Exception: return False
