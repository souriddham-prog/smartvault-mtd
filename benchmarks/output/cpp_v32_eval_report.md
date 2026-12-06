# SmartVault v3.2.0 C++20 Adversarial & Memory Forensics Report

## 1. Offline Single-Share Shamir (2, 3) Attack (`offline_attacker_v32.cpp`)

| Metric | Measured Value | Security Verdict |
| :--- | ---: | :--- |
| Worker Threads (`std::jthread`) | 4 | Full multi-core saturation |
| Candidate Share 2 Guesses Tested | 1000000 | GF(2^8) `0x11B` + SHA3-256 check |
| Recovered Matches vs. Target SHA3-256 | 0 / 1000000 | **PASS** (Information-theoretic bound) |
| Attack Throughput | 1116364.97 guesses/sec (895.76 ms) | 2^-256 keyspace unaffected |
| Reconstructed Pepper Byte Entropy | 8.0000 bits/byte (max 8.0000) | Uniform distribution (`chi2=275.61`, df=255) |

## 2. Offline AES-256-CTR Oracle & Dual-Header Indistinguishability

| Metric | Single Workspace | Dual Workspace (Coercion) | Verdict |
| :--- | ---: | ---: | :--- |
| Header Byte Size (`vault_v32.header`) | 16928 B | 16928 B | **PASS** (`0 B` delta) |
| PassT5 / Tweak Guesses Executed | 100000 | 100000 | 201744 env unwraps/sec (1982.71 ms) |
| Auth-Tag / Padding Oracle Errors | 0 | 0 | **PASS** (`0` oracles; `200000` size-matched decoys) |
| Header Shannon Entropy | 7.9866 bits/byte | 7.9896 bits/byte | Indistinguishable high-entropy ciphertext |
| Two-Sample `chi2` (df=255) & KS Distance | `chi2=246.62` | `KS=0.00662` | **PASS** (No structural distinguisher; critical `p=0.01` = 310.46) |

---

## 3. OS-Locked RAM Scrubber & Heap Forensics (`mem_scrubber_probe.cpp`)

| Buffer Strategy | Arena Trials | OS Page-Locked (`no swap`) | Residual Secret Matches (`SV32_SECRET_KEY_MATERIAL_*`) | Latency (ns/op) |
| :--- | ---: | ---: | ---: | ---: |
| Baseline (`std::vector` + `std::fill` under `-O3`) | 1000 | 0 / 1000 (**Swappable**) | **0 / 1000** | 397.4 ns |
| Hardened (`SecureBuffer<32>`, `VirtualLock` + `SecureZeroMemory` + `VirtualUnlock`) | 1000 | **1000 / 1000 (Locked)** | **0 / 1000** (**PASS**) | 3618.3 ns |

> Standalone heap `SecureBuffer<32>` check: `64 / 64` page-locked & barrier-wiped cleanly (`sink=3984409813769463920`).
