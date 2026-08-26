"""Measured crypto microbenchmark; run from repository root."""
from __future__ import annotations
import json, statistics, time, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from app.crypto import post_quantum, signatures
from app.crypto.kdf import derive_session_key
from app.crypto.symmetric import encrypt_file, decrypt_file
from app.crypto.protocol import create_envelope, open_envelope

N, payload = 20, b"benchmark-data" * 8192
def measure(fn):
    values=[]
    for _ in range(N):
        start=time.perf_counter_ns(); fn(); values.append((time.perf_counter_ns()-start)/1e6)
    return round(statistics.mean(values),3)
def main():
    x1,x2=X25519PrivateKey.generate(),X25519PrivateKey.generate(); xp2=x2.public_key()
    pk,sk=post_quantum.generate_keypair(); ct,ss=post_quantum.encapsulate(pk)
    spk,ssk=signatures.generate_keypair(); msg=b"signed package"; sig=signatures.sign(ssk,msg)
    key=derive_session_key(ss,"post_quantum"); encrypted=encrypt_file(payload,key)
    r={"iterations":N,"payload_bytes":len(payload),"x25519_keygen_ms":measure(X25519PrivateKey.generate),"x25519_agreement_ms":measure(lambda:x1.exchange(xp2)),"ml_kem_keygen_ms":measure(post_quantum.generate_keypair),"ml_kem_encapsulation_ms":measure(lambda:post_quantum.encapsulate(pk)),"ml_kem_decapsulation_ms":measure(lambda:post_quantum.decapsulate(sk,ct)),"hkdf_ms":measure(lambda:derive_session_key(ss,"post_quantum")),"aes_gcm_encrypt_ms":measure(lambda:encrypt_file(payload,key)),"aes_gcm_decrypt_ms":measure(lambda:decrypt_file(encrypted['ciphertext'],key,encrypted['nonce'])),"ml_dsa_sign_ms":measure(lambda:signatures.sign(ssk,msg)),"ml_dsa_verify_ms":measure(lambda:signatures.verify(spk,msg,sig))}
    modes={}
    for mode in ("classical","post_quantum","hybrid"):
        def op():
            p,c=create_envelope(payload,"benchmark.bin",mode); assert open_envelope(p,c)==payload; return p
        sample=op(); modes[mode]={"total_processing_ms":measure(op),"package_bytes":len(json.dumps(sample).encode()),"overhead_bytes":len(json.dumps(sample).encode())-len(payload)}
    r["modes"]=modes
    print(json.dumps(r,indent=2))
if __name__=="__main__": main()
