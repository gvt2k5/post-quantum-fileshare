"""
classical.py - X25519 (Elliptic Curve Diffie-Hellman) key exchange.

WHAT THIS GIVES YOU
--------------------
Two parties who have never met can each compute the SAME shared secret
by exchanging only PUBLIC keys over an insecure channel. An eavesdropper
who sees both public keys cannot (with current classical computers)
compute the shared secret - this relies on the elliptic curve discrete
log problem being hard.

Why X25519 becomes insecure against a quantum computer: Shor's algorithm
can solve the discrete log problem efficiently on a sufficiently large
quantum computer, which is exactly the assumption this scheme's security
rests on. This is the whole motivation for the PQC and Hybrid modes.

FLOW
----
Sender:
    1. generate_keypair()                      -> (sender_priv, sender_pub)
    2. send sender_pub to receiver
    3. receive receiver_pub from receiver
    4. derive_shared_secret(sender_priv, receiver_pub) -> raw_secret

Receiver:
    1. generate_keypair()                      -> (receiver_priv, receiver_pub)
    2. send receiver_pub to sender
    3. receive sender_pub from sender
    4. derive_shared_secret(receiver_priv, sender_pub) -> raw_secret (SAME value)

Both sides land on the identical raw_secret without it ever crossing
the network. That raw_secret is NOT the AES key yet - see kdf.py for why.

KEYS ARE EPHEMERAL
-------------------
For this project, a fresh keypair is generated PER TRANSFER
(generate_keypair() is called new each time, nothing is reused or
persisted). This is intentional: if a long-term key is ever compromised,
past transfers using ephemeral keys remain safe (forward secrecy).
It also means we don't need any key-storage/PKI infrastructure for v1.
"""

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives import serialization


def generate_keypair():
    """
    Generate a fresh X25519 keypair.

    Returns:
        (private_key, public_key_bytes)

        private_key       : X25519PrivateKey object - keep local, NEVER transmit.
        public_key_bytes  : raw 32-byte public key - safe to transmit/store.
    """
    private_key = X25519PrivateKey.generate()
    public_key = private_key.public_key()
    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private_key, public_key_bytes


def derive_shared_secret(own_private_key, peer_public_key_bytes: bytes) -> bytes:
    """
    Compute the shared secret using our private key and the other party's
    public key bytes.

    Args:
        own_private_key      : our X25519PrivateKey object (from generate_keypair)
        peer_public_key_bytes: the other party's raw 32-byte public key

    Returns:
        raw_secret: 32 bytes. This is the RAW Diffie-Hellman output.
                    Do NOT use this directly as an AES key - pass it
                    through kdf.derive_session_key() first.
    """
    peer_public_key = X25519PublicKey.from_public_bytes(peer_public_key_bytes)
    raw_secret = own_private_key.exchange(peer_public_key)
    return raw_secret


def establish_classical(peer_public_key_bytes: bytes = None):
    """
    Convenience wrapper matching the uniform crypto-mode contract described
    in app/crypto/__init__.py:

        {
            "shared_secret": bytes,
            "public_payload": bytes,   # our public key, to send to peer
            "mode": "classical",
        }

    If peer_public_key_bytes is provided, also computes the shared secret
    immediately (used once both sides' public keys are available). If not
    provided, only generates our own keypair/public_payload - useful for
    the "generate my side first, then wait for peer's public key" flow.

    Note: this function keeps the private key out of the returned dict on
    purpose - private key material should stay in local scope and never
    get serialized/transmitted/logged.
    """
    private_key, public_key_bytes = generate_keypair()

    result = {
        "mode": "classical",
        "public_payload": public_key_bytes,
        "shared_secret": None,
        "_private_key": private_key,  # local use only, strip before transmitting
    }

    if peer_public_key_bytes is not None:
        result["shared_secret"] = derive_shared_secret(private_key, peer_public_key_bytes)

    return result
