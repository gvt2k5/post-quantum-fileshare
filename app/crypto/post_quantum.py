"""ML-KEM-768 adapter using pqcrypto; no primitive is implemented here."""
from pqcrypto.kem import ml_kem_768

def generate_keypair(): return ml_kem_768.keygen()
def encapsulate(public_key: bytes):
    ciphertext, shared_secret = ml_kem_768.encaps(public_key)
    return ciphertext, shared_secret
def decapsulate(secret_key: bytes, ciphertext: bytes): return ml_kem_768.decaps(secret_key, ciphertext)
