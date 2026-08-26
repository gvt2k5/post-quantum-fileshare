"""
app/crypto package

This is the heart of the project. It will eventually contain:

  classical.py   - X25519 key exchange
  post_quantum.py- ML-KEM (Kyber) key encapsulation
  hybrid.py       - combines classical.py + post_quantum.py secrets
  kdf.py          - HKDF: turns raw shared secret(s) into an AES key
  symmetric.py    - AES-256-GCM file encryption/decryption
  signatures.py   - ML-DSA (Dilithium) sign/verify

Design rule we're following (important for your paper's methodology
section): every mode - Classical, PQC, Hybrid - must produce output in
the SAME shape, so the rest of the system (symmetric encryption,
signing, transfer) doesn't need to know or care which mode was used.

That shape is a plain Python dict:

    {
        "shared_secret": bytes,     # raw secret material from key establishment
        "public_payload": bytes,    # whatever must be sent to the other party
                                     # (e.g. sender's X25519 pubkey, or ML-KEM
                                     # ciphertext) so they can derive the same secret
        "mode": "classical" | "post_quantum" | "hybrid",
    }

This uniform shape is *why* the mode switch in the UI can just swap which
function is called, with zero changes anywhere else in the pipeline -
and it's exactly what makes the benchmarking comparison in Step 7 fair:
we're timing three implementations of the same interface.
"""
