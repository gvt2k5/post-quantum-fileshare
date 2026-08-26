# Post-Quantum Secure File Transfer System

A file transfer system supporting three cryptographic modes for key
establishment - **Classical** (X25519), **Post-Quantum** (ML-KEM), and
**Hybrid** (X25519 + ML-KEM) - followed by HKDF key derivation,
AES-256-GCM file encryption, and ML-DSA digital signatures.

## Project structure

```
app/
  crypto/     Pure cryptographic logic. No Flask/HTTP. Every function
              is callable and benchmarkable in isolation.
  routes/     Flask endpoints. Calls into crypto/ and storage/, contains
              no crypto logic itself.
  storage/    Where encrypted blobs + transfer metadata live. Never
              touches plaintext or private key material.
  main.py     Flask app factory.
tests/        Unit tests, mirroring the app/ structure.
benchmarks/   Scripts that time each crypto operation across modes and
              file sizes, producing the comparison data for the paper.
```

Why this split? So the crypto core stays independently testable and
benchmarkable, and so replacing/upgrading the web layer later never
requires touching cryptographic code.

## Setup

### 1. System dependency: liboqs

`liboqs-python` is a Python wrapper around `liboqs`, the C reference
library for post-quantum algorithms (ML-KEM, ML-DSA). The C library
must be built/installed on your system first - the Python wrapper
alone isn't enough.

On Ubuntu/Debian:

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build libssl-dev python3-dev git

git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git
cd liboqs
mkdir build && cd build
cmake -GNinja -DBUILD_SHARED_LIBS=ON ..
ninja
sudo ninja install
sudo ldconfig
```

On macOS (with Homebrew):

```bash
brew install cmake ninja openssl
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir build && cd build
cmake -GNinja -DBUILD_SHARED_LIBS=ON ..
ninja
sudo ninja install
```

### 2. Python environment

```bash
cd pq-transfer
python3 -m venv venv
source venv/bin/activate       # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

If `pip install liboqs-python` fails to find the C library, set:

```bash
export LD_LIBRARY_PATH=/usr/local/lib:$LD_LIBRARY_PATH   # Linux
export DYLD_LIBRARY_PATH=/usr/local/lib:$DYLD_LIBRARY_PATH  # macOS
```

### 3. Config

```bash
cp .env.example .env
```

### 4. Run

```bash
python -m app.main
```

Visit `http://localhost:5000/health` - should return `{"status": "ok"}`.

## Status

This is Step 1 of the build (project skeleton). Crypto modules
(`classical.py`, `post_quantum.py`, `hybrid.py`, `kdf.py`,
`symmetric.py`, `signatures.py`) are not yet implemented - that's
Steps 2-5.
