# Index: claim to evidence

| Claim | Primary source | Script/case | Raw log |
|---|---|---|---|
| ML-KEM-512/768/1024 ek/dk/ct/ss sizes | FIPS 203 Table 2, https://csrc.nist.gov/pubs/fips/203/final | check_mlkem.py PARAMS lines | logs/run.log |
| Implicit rejection returns 32-byte pseudorandom value, no error, on mismatch | FIPS 203 Alg. 21 (ML-KEM.Decaps) | check_mlkem.py decaps_model tampered cases | logs/run.log |
| Rejection value deterministic per (z,c) and unequal to valid secret | FIPS 203 Alg. 21 Kbar derivation | check_mlkem.py deterministic/equality checks | logs/run.log |
| Wrong-length input is validation failure, distinct from implicit rejection | FIPS 203 input checks | check_mlkem.py input_length_check lines | logs/run.log |
| Oracle/timing/fault/downgrade mitigations | REPORT.md, THREAT_MODEL.md citing FIPS 203 | n/a (analysis) | n/a |

Files: README.md, REPORT.md, THREAT_MODEL.md, INDEX.md, check_mlkem.py, logs/run.log, .github/workflows/run.yml
Reproduce: python3 check_mlkem.py
