# ML-KEM Implicit-Rejection Assessment

Primary-source analysis, runnable checks, and threat model for ML-KEM implicit rejection (FIPS 203).

## Reproduce
```sh
python3 check_mlkem.py
```
Expected output is committed unedited at logs/run.log and ends with ALL_CHECKS_PASSED.

## Contents
- REPORT.md - findings and primary sources
- THREAT_MODEL.md - oracle/timing/fault/downgrade analysis
- INDEX.md - claim-to-evidence mapping
- check_mlkem.py - runnable parameter/size and tampered-ciphertext model checks
- logs/run.log - unedited output
