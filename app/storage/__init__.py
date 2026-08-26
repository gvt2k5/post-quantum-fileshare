"""
app/storage package

Handles WHERE encrypted blobs and transfer metadata live, and their
lifecycle (temporary storage + expiry/deletion after download - see
open question #7 in the brief). No cryptographic logic here; this
package only ever touches ciphertext, never plaintext or key material.
Built in Step 6.
"""
