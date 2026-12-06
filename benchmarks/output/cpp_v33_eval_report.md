# SmartVault v3.3.0 C++20 Evaluation Report

[PASS] SHA-256, SHA3-256, RFC 4231 HMAC-SHA256 Test Case 1, NIST AES-256-CTR vector.

## 1. Offline Bloom candidate filter

| Metric | Value |
|---|---:|
| Dictionary | 500000 |
| v3.2 public (K_BF,B) throughput | 141389 guesses/sec |
| Matching bucket n_b | 1 |
| Candidate reduction | 99.9998% |
| Empirical H(B) = I(PW;B,K), uniform dictionary | 9.2288 bits |
| v3.3 AEAD blob, no pepper | 0 offline candidate tests; 0% reduction |

### Leaked-pepper randomized-response sweep

| epsilon0 | q | Dice MAE | False accept | False reject |
|---:|---:|---:|---:|---:|
| 0.250000 | 0.4378 | 0.8636 | 0.9075 | 0.0000 |
| 0.500000 | 0.3775 | 0.8636 | 0.3500 | 0.0000 |
| 1.000000 | 0.2689 | 0.2018 | 0.0000 | 0.0000 |
| 2.000000 | 0.1192 | 0.1364 | 0.0000 | 0.0000 |
| inf | 0.0000 | 0.0000 | 0.0000 | 0.0000 |

Measured positional-bigram Hamming edit sensitivity Delta_H (sample edits): 46 / 256 bits.

## 2. Shamir (2,3) single-share guessing

| Guesses | Matches | Throughput | Verdict |
|---:|---:|---:|---|
| 1000000 | 0 | 1817553 guesses/sec | PASS |

## 3. Dual-envelope CTR oracle / header-byte statistics

| Model | Guesses | Decryption exceptions | Byte entropy (bits) | Chi-square (255 df) |
|---|---:|---:|---:|---:|
| Single workspace | 100000 | 0 | 7.98950 | 244.17391 |
| Dual workspace | 100000 | 0 | 7.98839 | 266.85822 |

---

## 4. Locked-RAM memory scrubber probe

| Buffer | Trials | Page-locked | Residual matches | Latency (ns/op) |
|---|---:|---:|---:|---:|
| Baseline fill | 1000 | 0/1000 | 1000 | 293.3 |
| SecureBuffer<32> | 1000 | 1000/1000 | 0 (PASS) | 2426.4 |

