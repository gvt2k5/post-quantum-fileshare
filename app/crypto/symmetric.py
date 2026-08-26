"""
symmetric.py - AES-256-GCM authenticated encryption for file contents.

WHY GCM (not CBC, not plain CTR)
-----------------------------------
GCM = CTR-mode encryption + a built-in authentication tag (GMAC).
That combination gives you BOTH properties a secure file transfer needs:

  - Confidentiality: file contents are hidden (like any encryption mode).
  - Integrity/authenticity: the 16-byte tag produced alongside the
    ciphertext lets the receiver detect ANY modification to the
    ciphertext - even a single flipped bit - during decryption.
    Decryption simply FAILS (raises an exception) if the tag doesn't
    match, rather than silently returning corrupted/tampered plaintext.

CBC mode, by contrast, only gives confidentiality - it has no built-in
tamper detection, so a tampered file would silently decrypt into
garbage (or worse, be exploitable) without you finding out. That's why
this project doesn't use it.

THE NONCE (IV)
----------------
GCM requires a nonce - 12 bytes (96 bits) is the standard/recommended
size (see app/crypto/params.py). The critical security rule: a given
key + nonce pair must NEVER be reused. Since we generate a fresh
session key per transfer (Step 2, ephemeral keys) AND a fresh random
nonce per encryption call here, reuse is not a practical concern for
this project's design.

The nonce is NOT secret - it's stored/transmitted alongside the
ciphertext (the receiver needs it to decrypt) but never reused across
encryptions with the same key.

THE AUTH TAG
--------------
The `cryptography` library's AESGCM class appends the 16-byte auth tag
to the end of the ciphertext automatically - callers don't need to
manage it separately. It's unpacked automatically on decrypt too.

WHAT THIS MODULE DOES NOT DO
-------------------------------
It has zero awareness of which key-establishment mode (classical/PQC/
hybrid) produced the key. It only ever sees a ready-made 32-byte AES
key from kdf.derive_session_key(). This is deliberate - see the
uniform-interface note in app/crypto/__init__.py.
"""

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.crypto.params import AES_NONCE_SIZE


def encrypt_file(plaintext: bytes, key: bytes) -> dict:
    """
    Encrypt file bytes with AES-256-GCM.

    Args:
        plaintext: raw file bytes to encrypt.
        key: 32-byte AES key (from kdf.derive_session_key).

    Returns:
        {
            "ciphertext": bytes,  # includes the 16-byte auth tag appended
            "nonce": bytes,       # 12 bytes, must be sent alongside ciphertext
        }
    """
    nonce = os.urandom(AES_NONCE_SIZE)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return {"ciphertext": ciphertext, "nonce": nonce}


def decrypt_file(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
    """
    Decrypt AES-256-GCM ciphertext back into the original file bytes.

    Args:
        ciphertext: bytes produced by encrypt_file (tag included).
        key: the SAME 32-byte AES key used to encrypt.
        nonce: the SAME 12-byte nonce used to encrypt.

    Returns:
        The original plaintext bytes.

    Raises:
        cryptography.exceptions.InvalidTag if the ciphertext or nonce
        was tampered with / doesn't match the key - this is GCM's
        built-in integrity check firing. Callers (route/receiver logic)
        should catch this and reject the transfer rather than exposing
        the exception directly to the end user.
    """
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    return plaintext
