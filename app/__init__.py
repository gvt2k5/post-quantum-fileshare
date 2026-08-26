"""
app package

This is the top-level package for the secure file transfer system.
It's split into three concerns that are kept deliberately separate:

  app/crypto/    - pure cryptographic logic. No Flask, no HTTP, no files-on-disk
                   concerns here. Every function should be testable and
                   benchmarkable by just calling it with bytes in, bytes out.

  app/routes/    - Flask endpoints (upload, download, transfer status).
                   These call into app/crypto and app/storage but contain
                   no cryptographic logic themselves.

  app/storage/   - where encrypted blobs + metadata live (temporary storage,
                   transfer codes, expiry). Also has no crypto logic.

Why separate crypto from the web layer at all?
Because for your research paper, you need to benchmark key-establishment,
encryption, signing etc. in isolation - without Flask request/response
overhead polluting the timing numbers. Keeping crypto/ as plain Python
functions means benchmarks/ can import and time them directly.
"""
