# ML-KEM Implicit-Rejection Assessment

## Scope
Assessment of decapsulation failure handling for ML-KEM in a postfiatd/XRPL-derived protocol design. This pack demonstrates interface/model behavior with runnable scripts; it does not verify any specific production implementation, its constant-time behavior, or its side-channel resistance.

## Primary sources
- NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (final, 13 Aug 2024): https://csrc.nist.gov/pubs/fips/203/final and DOI https://doi.org/10.6028/NIST.FIPS.203
- NIST SP 800-227 (KEM usage guidance, linked from the FIPS 203 page).
- RFC 9180 (HPKE) for KEM interface expectations in protocols: https://www.rfc-editor.org/rfc/rfc9180

## Findings
1. Parameter sets and sizes (FIPS 203 Table 2): ML-KEM-512 ek=800 dk=1632 ct=768 ss=32 bytes; ML-KEM-768 ek=1184 dk=2400 ct=1088 ss=32; ML-KEM-1024 ek=1568 dk=3168 ct=1568 ss=32. Checked by check_mlkem.py (see logs/run.log).
2. Implicit rejection (FIPS 203 ML-KEM.Decaps, Algorithm 21): decapsulation re-encrypts and compares; on mismatch it returns a pseudorandom value Kbar derived from the secret z and the ciphertext via SHAKE256, rather than an error. The caller therefore cannot distinguish failure from success by return shape alone, which is the point: it denies a decapsulation oracle.
3. Consequences for protocol design: (a) never add an explicit failure branch, error code, retry, or log line that reveals mismatch; (b) select between K and Kbar in constant time and compare ciphertexts in constant time; (c) treat the resulting shared secret as untrusted until key confirmation / AEAD verification succeeds; (d) wrong-length or malformed inputs are input-validation failures handled before decapsulation, distinct from implicit rejection; (e) z must remain secret and be generated/stored with the decapsulation key; leaking z lets an attacker compute Kbar for chosen ciphertexts.
4. Demonstrated by script: tampered ciphertexts of correct length yield a deterministic 32-byte rejection value unequal to the valid secret, for all three parameter sets; wrong lengths are flagged by input-length checks. The script models SHAKE256 with SHA-256 (stdlib only) and checks interface properties, not FIPS 203 byte-exact outputs.

## Not verified
Constant-time execution, fault resistance, RNG quality, and any production postfiatd/XRPL code path. Those require implementation review and measurement on target hardware.

## Reproduction
python3 check_mlkem.py
