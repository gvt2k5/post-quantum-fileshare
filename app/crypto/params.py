"""
Algorithm parameter choices, centralized.

This file exists so that every "which exact variant of the algorithm are
we using" decision lives in ONE place, not scattered across modules.
This matters for your report: reviewers/evaluators will ask "which
parameter set?" and you want a single source of truth to point to,
and a single place to change if you decide to benchmark a different
security level later.

These are proposed defaults (see open question #11/#12 from the brief).
We will confirm/change them in Steps 3-5 when we write the code that
actually uses them.
"""

# ML-KEM (Kyber) parameter set.
# ML-KEM-768 is the NIST Level 3 (~AES-192-equivalent) parameter set and
# is the most commonly used "balanced" choice in PQC research/benchmarks.
# liboqs also offers ML-KEM-512 (faster, lower security) and
# ML-KEM-1024 (slower, higher security) if we want extra comparison points.
ML_KEM_VARIANT = "ML-KEM-768"

# ML-DSA (Dilithium) parameter set.
# ML-DSA-65 is the NIST Level 3 parameter set, matched to ML-KEM-768 above
# so both PQC primitives target the same security level.
ML_DSA_VARIANT = "ML-DSA-65"

# HKDF hash function.
HKDF_HASH = "SHA-256"

# AES-GCM key size in bytes. 32 bytes = AES-256.
AES_KEY_SIZE = 32

# AES-GCM nonce size in bytes. 12 bytes (96 bits) is the standard/recommended
# nonce size for GCM - using a different size is legal but non-standard and
# has weaker security guarantees, so we fix it here deliberately.
AES_NONCE_SIZE = 12
