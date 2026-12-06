# SmartVault v3.3.1 C++20 Evaluation Report

[PASS] SHA-256, SHA3-256, RFC 4231 HMAC, NIST AES-256-CTR, RFC 5869 HKDF Test Case 1, Shamir (2,3) pairs/corruption.

## 1. Offline Bloom filtering

| Metric | Value |
|---|---:|
| Deterministic dictionary size | 500000 |
| v3.2 public-filter throughput | 122050 guesses/sec |
| Matching candidate bucket | 1 |
| Candidate reduction | 99.9998% |
| Empirical I(PW;B,K), uniform prior | 7.6439 bits |
| v3.3.1 60-byte AEAD blob without pepper | 0 testable candidates; 0% reduction |

### Leaked-pepper DP sweep (independent randomized-response masks)

| epsilon0 | q | two-sided Dice MAE | one-sided live-unlock Dice MAE | false accept | false reject |
|---:|---:|---:|---:|---:|---:|
| 0.250000 | 0.4378 | 0.6050 | 0.8333 | 0.3010 | 0.6830 |
| 0.500000 | 0.3775 | 0.5132 | 0.8333 | 0.3240 | 0.5720 |
| 1.000000 | 0.2689 | 0.3145 | 0.8333 | 0.1800 | 0.4550 |
| 2.000000 | 0.1192 | 0.1338 | 0.1750 | 0.0010 | 0.4210 |
| inf | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |

Observed edit sensitivity on evaluated edits: Delta_H=40/256 bits.

## 2. Shamir single-share guessing

| Guesses | Matches | Rate | Result |
|---:|---:|---:|---|
| 1000000 | 0 | 1651280 guesses/sec | PASS |

## 3. Structured v3.3.1 header CTR sanity

Empirical byte-entropy/chi-square sanity only; this is not a formal indistinguishability proof. The loop decrypts fixed-length CTR payloads (which have no authentication exception/oracle) and sinks outputs into an atomic checksum.

| Serialized model | Header bytes | Header byte entropy (bits) | Chi-square (255 df) | CTR guesses | Exceptions |
|---|---:|---:|---:|---:|---:|
| Single workspace | 16874 | 7.99102 | 209.03141 | 100000 | 0 |
| Dual workspace | 16874 | 7.99075 | 214.34135 | 100000 | 0 |

Atomic output checksum: 77823139317721840.

---

## Locked-RAM scrubber and scoped forensic check

This scan checks only the dedicated locked test arena; it is not a process-wide memory-erasure guarantee. Secrets are constructed in-place, then barrier-wiped before unlocking.

| Buffer method | Trials | Locked buffers | Residual matches in locked test arena | Latency (ns/op) |
|---|---:|---:|---:|---:|
| Baseline arena (no wiping) | 1000 | 0/1000 | 1000 | 182.2 |
| SecureBuffer<32> | 1000 | 1000/1000 | 0 (PASS) | 1988.0 |

Checksum sink: 0.
