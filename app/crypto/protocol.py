"""Authenticated envelope protocol for classical, ML-KEM, and hybrid transfers."""

import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .kdf import derive_session_key
from .symmetric import encrypt_file, decrypt_file
from . import post_quantum, signatures


def _b(x):
    return base64.b64encode(x).decode()


def _u(x):
    return base64.b64decode(x.encode(), validate=True)


def _canonical(meta):
    return json.dumps(
        meta,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def create_envelope(
    plaintext: bytes,
    filename: str,
    mode: str,
) -> tuple[dict, dict]:
    """Create a self-contained receiver package.

    Ephemeral private key material is never serialized.
    """

    if mode not in {"classical", "post_quantum", "hybrid"}:
        raise ValueError("unsupported crypto mode")

    # Generate an ephemeral X25519 keypair for this transfer.
    receiver_x = X25519PrivateKey.generate()
    receiver_pub = receiver_x.public_key().public_bytes(
        Encoding.Raw,
        PublicFormat.Raw,
    )

    sender_x = X25519PrivateKey.generate()
    sender_pub = sender_x.public_key().public_bytes(
        Encoding.Raw,
        PublicFormat.Raw,
    )

    # X25519 shared secret.
    x_secret = sender_x.exchange(
        X25519PublicKey.from_public_bytes(receiver_pub)
    )

    # ML-KEM-768 key encapsulation.
    kem_pk, kem_sk = post_quantum.generate_keypair()
    kem_ct, kem_secret = post_quantum.encapsulate(kem_pk)

    # Select the key-establishment material.
    #
    # Classical:
    #     X25519
    #
    # Post-quantum:
    #     ML-KEM-768
    #
    # Hybrid:
    #     X25519 || ML-KEM-768
    raw = (
        x_secret
        if mode == "classical"
        else kem_secret
        if mode == "post_quantum"
        else x_secret + kem_secret
    )

    # Derive the AES-256 session key using HKDF-SHA256.
    key = derive_session_key(raw, mode)

    # Encrypt the actual file using AES-256-GCM.
    encrypted = encrypt_file(plaintext, key)

    # Generate an ML-DSA-65 signing keypair.
    sign_pk, sign_sk = signatures.generate_keypair()

    # Cryptographic metadata exposed to the UI.
    meta = {
        "version": 1,
        "filename": os.path.basename(filename),
        "mode": mode,
        "sha256": hashlib.sha256(plaintext).hexdigest(),
        "key_exchange": (
            "X25519"
            if mode == "classical"
            else "ML-KEM-768"
            if mode == "post_quantum"
            else "X25519 + ML-KEM-768"
        ),
        "kdf": "HKDF-SHA256",
        "encryption": "AES-256-GCM",
        "signature": "ML-DSA-65",
        "nonce": _b(encrypted["nonce"]),
        "nonce_bytes": len(encrypted["nonce"]),
        "ciphertext_bytes": len(encrypted["ciphertext"]),
        "x25519_sender_public": _b(sender_pub),
        "x25519_public_bytes": len(sender_pub),
        "ml_kem_ciphertext": _b(kem_ct),
        "ml_kem_ciphertext_bytes": len(kem_ct),
        "signing_public": _b(sign_pk),
    }

    # Sign the canonical metadata + ciphertext.
    signed = _canonical(meta) + encrypted["ciphertext"]
    signature = signatures.sign(sign_sk, signed)

    package = {
        "metadata": meta,
        "ciphertext": _b(encrypted["ciphertext"]),
        "signature": _b(signature),
    }

    # Private material stays local and is never serialized.
    context = {
        "x25519_private": receiver_x,
        "ml_kem_private": kem_sk,
    }

    return package, context


def open_envelope(package: dict, receiver_context: dict) -> bytes:
    """Verify and decrypt a previously created envelope."""

    meta = package["metadata"]
    ciphertext = _u(package["ciphertext"])

    # 1. Verify ML-DSA-65 signature before decrypting.
    signed = _canonical(meta) + ciphertext

    if not signatures.verify(
        _u(meta["signing_public"]),
        signed,
        _u(package["signature"]),
    ):
        raise ValueError("ML-DSA signature verification failed")

    mode = meta["mode"]

    # 2. Recover the X25519 shared secret.
    receiver_x = receiver_context["x25519_private"]

    x_secret = receiver_x.exchange(
        X25519PublicKey.from_public_bytes(
            _u(meta["x25519_sender_public"])
        )
    )

    # 3. Decapsulate the ML-KEM-768 shared secret.
    kem_secret = post_quantum.decapsulate(
        receiver_context["ml_kem_private"],
        _u(meta["ml_kem_ciphertext"]),
    )

    # 4. Reconstruct the same key-establishment material.
    raw = (
        x_secret
        if mode == "classical"
        else kem_secret
        if mode == "post_quantum"
        else x_secret + kem_secret
    )

    # 5. Derive the same AES-256 session key.
    key = derive_session_key(raw, mode)

    # 6. Decrypt and authenticate using AES-256-GCM.
    plain = decrypt_file(
        ciphertext,
        key,
        _u(meta["nonce"]),
    )

    # 7. Verify the original file's SHA-256 hash.
    if hashlib.sha256(plain).hexdigest() != meta["sha256"]:
        raise ValueError("SHA-256 integrity mismatch")

    return plain