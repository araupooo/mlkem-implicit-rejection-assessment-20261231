# Threat Model: ML-KEM Implicit Rejection

Assets: decapsulation key (including implicit-rejection secret z), shared secrets, session keys.
Adversary: network attacker submitting chosen/tampered ciphertexts, observing responses, timing, errors; possible co-tenant.

| Threat | Mechanism | Mitigation |
|---|---|---|
| Decapsulation oracle | Explicit failure distinguishes valid from tampered ciphertexts | Implicit rejection per FIPS 203 Alg. 21; no error branch, log, retry, or timing difference on mismatch |
| Timing/cache side channel | Early-exit compare or branchy K/Kbar selection | Constant-time compare and select; validated library; measure on target |
| Fault injection | Skipping re-encryption check | Redundant checks where warranted; fail to Kbar, never to K |
| z leakage | Attacker computes Kbar for chosen ciphertexts | Protect z as key material; zeroize; never log |
| Downgrade | Weaker parameter set or classical fallback | Authenticate negotiation transcript; pin minimums |
| Malformed input DoS | Wrong-length ciphertexts reaching decapsulation | Length validation before decapsulation; rate limits |
| Misuse of rejected secret | Kbar-derived keys treated as authenticated | Key confirmation / AEAD verification; bind transcript |

Residual risk: implementation side channels and RNG failure require code review plus measurement; outside demonstrated scope.
Primary source: NIST FIPS 203 https://csrc.nist.gov/pubs/fips/203/final
