import hashlib, hmac, json
# FIPS 203 Table 2 sizes (bytes): ek, dk, ciphertext, shared secret
PARAMS={"ML-KEM-512":(800,1632,768,32),"ML-KEM-768":(1184,2400,1088,32),"ML-KEM-1024":(1568,3168,1568,32)}
# Model of FIPS 203 Alg.21 implicit rejection: on re-encryption mismatch return Kbar=SHAKE256(z||c,32), never an error.
# SHA-256 stands in for SHAKE256 in this stdlib-only model; the interface property checked is shape/determinism/separation.
def kbar(z,c): return hashlib.sha256(z+c).digest()
def decaps_model(z,c,valid,k): return k if valid else kbar(z,c)
for name,(ek,dk,ct,ss) in PARAMS.items():
    assert ss==32 and ek>0 and dk>ek and ct>0
    print(name, "ek",ek,"dk",dk,"ct",ct,"ss",ss, "sha256_params",hashlib.sha256(f"{name}:{ek}:{dk}:{ct}:{ss}".encode()).hexdigest())
z=bytes(range(32)); k=bytes([7])*32
for name,(ek,dk,ct,ss) in PARAMS.items():
    c=hashlib.sha256(name.encode()).digest()*(ct//32)
    tampered=bytes([c[0]^1])+c[1:]
    out_valid=decaps_model(z,c,True,k); out_bad=decaps_model(z,tampered,False,k); out_bad2=decaps_model(z,tampered,False,k)
    assert len(out_valid)==len(out_bad)==32 and out_bad==out_bad2 and not hmac.compare_digest(out_bad,k)
    print(name,"tampered_len",len(tampered),"implicit_rejection_len",len(out_bad),"deterministic",out_bad==out_bad2,"equals_valid_secret",out_bad==k,"sha256_rejected",hashlib.sha256(out_bad).hexdigest(),"sha256_tampered_ct",hashlib.sha256(tampered).hexdigest())
# Failure cases: wrong-length ciphertext must be rejected at input validation before decapsulation (FIPS 203 input checks), not via implicit rejection
for bad_len in (0,31,767,769):
    print("input_length_check",bad_len,"accepted_for_ML-KEM-512",bad_len==768)
print("ALL_CHECKS_PASSED")
