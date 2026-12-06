# SmartVault v3.3.2 C++20 Evaluation Report

[PASS] SHA-256, SHA3-256, RFC 4231 HMAC, NIST AES-256-CTR, RFC 5869 HKDF, Shamir vectors.

[PASS] One-sided estimator sanity: q=0 exact Dice; 200000 independent draws, intersection estimate bias=-0.00698 bits (tolerance 0.06).

## 1. Offline Bloom candidate filtering

| Metric | Value |
|---|---:|
| Dictionary uniqueness | 500000 / 500000 distinct |
| Public-filter throughput | 82389 guesses/sec |
| Matching candidate bucket | 1 |
| Candidate reduction | 99.9998% |
| Empirical I(PW;B,K), uniform prior | 18.9316 bits |
| v3.3.2 AEAD blob without pepper | 0 offline candidate tests; 0% reduction |

### Leaked-pepper DP sweep (independent masks)

| epsilon0 | q | two-sided Dice MAE | one-sided live Dice MAE | false accept | false reject |
|---:|---:|---:|---:|---:|---:|
| 0.250000 | 0.4378 | 0.6125 | 0.4952 | 0.3190 | 0.6940 |
| 0.500000 | 0.3775 | 0.5077 | 0.2789 | 0.2910 | 0.5870 |
| 1.000000 | 0.2689 | 0.3270 | 0.1506 | 0.1780 | 0.5080 |
| 2.000000 | 0.1192 | 0.1336 | 0.0891 | 0.0000 | 0.4370 |
| inf | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |

## 2. Shamir single-share resistance

| Share-2 guesses | Matches | Throughput | Result |
|---:|---:|---:|---|
| 1000000 | 0 | 1615585 guesses/sec | PASS |

## 3. Actual Java-serialized v3.3.2 header CTR check

Empirical byte-entropy/chi-square sanity plus zero-exception CTR oracle verification; this is not a formal indistinguishability proof. The evaluator reads Java-exported fixture bytes and sinks each decrypted output into an atomic checksum.

| Fixture | Header bytes | Byte entropy (bits) | Chi-square (255 df) | Guess decryptions | Exceptions |
|---|---:|---:|---:|---:|---:|
| Java single workspace | 17505 | 7.98796 | 293.33967 | 100000 | 0 |
| Java dual workspace | 17505 | 7.98948 | 255.84273 | 100000 | 0 |

Atomic output checksum: 4389970275311880860.

---

## Locked-RAM scrubber and scoped forensic check

This scan checks only the dedicated locked test arena; it is not a process-wide memory-erasure guarantee. Secrets are constructed in-place, then barrier-wiped before unlocking.

| Buffer method | Trials | Locked buffers | Residual matches in locked test arena | Latency (ns/op) |
|---|---:|---:|---:|---:|
| Baseline arena (no wiping) | 1000 | 0/1000 | 1000 | 178.5 |
| SecureBuffer<32> | 1000 | 1000/1000 | 0 (PASS) | 2012.6 |

Checksum sink: 0.
