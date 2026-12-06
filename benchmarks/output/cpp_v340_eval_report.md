# SmartVault v3.4.0 C++20 Evaluation Report

[PASS] SHA-256, SHA3-256, RFC 4231 HMAC-SHA256, NIST AES-256-CTR, RFC 5869 HKDF, and Shamir startup vectors.

[PASS] Estimator sanity: q=0 exact Dice; 200000 independent draws; intersection-numerator bias=-0.00868 bits (tolerance 0.06).

## 1. Offline Bloom candidate filtering

| Metric | Value |
|---|---:|
| Unique dictionary entries | 500000 / 500000 distinct |
| Public-filter throughput | 33751 guesses/sec |
| Matching candidate bucket | 1 |
| Candidate reduction | 99.9998% |
| Empirical I(PW;B,K), uniform prior | 18.9316 bits |
| Pepper-protected AEAD blob without pepper | 0 offline candidate tests; 0% reduction |

### Leaked-pepper DP sweep: independent noise masks

Only the debiased intersection numerator is unbiased; the clamped Dice scores are plug-in ratio estimators. FA/FR below use the live one-sided rule (stored sketch noisy, live candidate unflipped; threshold 0.80).

| epsilon0 | q | two-sided offline Dice MAE | one-sided live plug-in Dice MAE | live FA | live FR |
|---:|---:|---:|---:|---:|---:|
| 0.250000 | 0.4378 | 0.5901 | 0.4894 | 0.1290 | 0.6560 |
| 0.500000 | 0.3775 | 0.4974 | 0.2826 | 0.0760 | 0.3960 |
| 1.000000 | 0.2689 | 0.3073 | 0.1500 | 0.0100 | 0.2400 |
| 2.000000 | 0.1192 | 0.1349 | 0.0910 | 0.0000 | 0.0440 |
| inf | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |

## 2. Shamir (2,3) single-share guessing

| Share-2 guesses | Matches | Throughput | Result |
|---:|---:|---:|---|
| 1000000 | 0 | 1513263 guesses/sec | PASS |

## 3. Actual Java-serialized SV340 header CTR sanity

Empirical byte-entropy/chi-square sanity plus zero-exception CTR oracle verification; this is not a formal indistinguishability proof. Both actual Java fixtures were read and checked for SV340 magic and equal fixed length; each decrypted output is folded into an atomic checksum.

| Java fixture | Header bytes | Byte entropy (bits) | Chi-square (255 df) | CTR guesses | Exceptions |
|---|---:|---:|---:|---:|---:|
| Single workspace | 17874 | 7.98923 | 274.04252 | 100000 | 0 |
| Dual workspace | 17874 | 7.98800 | 296.01320 | 100000 | 0 |

Atomic output checksum: 6481795299955723561.

---

## Locked-RAM scrubber and scoped forensic check

This scan checks only the dedicated locked test arena; it is not a process-wide memory-erasure guarantee. Secrets are constructed in-place, then barrier-wiped before unlocking.

| Buffer method | Trials | Locked buffers | Residual matches in locked test arena | Latency (ns/op) |
|---|---:|---:|---:|---:|
| Baseline arena (no wiping) | 1000 | 0/1000 | 1000 | 259.4 |
| SecureBuffer<32> | 1000 | 1000/1000 | 0 (PASS) | 2998.3 |

Checksum sink: 0.
