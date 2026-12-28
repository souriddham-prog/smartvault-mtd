# SmartVault v4.0.0 C++20 Evaluation Report

[PASS] SHA-256, SHA3-256, RFC 4231 HMAC-SHA256, NIST AES-256-CTR, RFC 5869 HKDF, and Shamir startup vectors.

[PASS] Estimator sanity: q=0 exact Dice; 200000 independent draws; intersection-numerator bias=-0.00868 bits (tolerance 0.06).

## 1. Offline Bloom candidate filtering

| Metric | Value |
|---|---:|
| Unique dictionary entries | 500000 / 500000 distinct |
| Public-filter throughput | 68497 guesses/sec |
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
| 1000000 | 0 | 1235738 guesses/sec | PASS |

## 3. Actual Java-serialized SV400 header CTR sanity

Empirical byte-entropy/chi-square sanity plus zero-exception CTR oracle verification; this is not a formal indistinguishability proof. Both actual Java fixtures were read and checked for SV400 magic and equal fixed length; each decrypted output is folded into an atomic checksum.

| Java fixture | Header bytes | Byte entropy (bits) | Chi-square (255 df) | CTR guesses | Exceptions |
|---|---:|---:|---:|---:|---:|
| Single workspace | 26995 | 7.99203 | 299.56922 | 100000 | 0 |
| Dual workspace | 26995 | 7.99200 | 299.72095 | 100000 | 0 |

Atomic output checksum: 14302461727095273251.

---

## Page-Aligned Memory Scrubber Probe (v4.0.0)

Each trial buffer is allocated on its own 4 KiB page-aligned boundary; VirtualLock/mlock is applied and released per page so no OS page is shared across sibling buffers.

| Buffer method | Trials | Distinct locked pages | Residual matches | Latency (ns/op) |
|---|---:|---:|---:|---:|
| Per-page lock/wipe/unlock | 1000 | 44/1000 | 0 (PASS) | 3679.3 |

Checksum sink: 0.
