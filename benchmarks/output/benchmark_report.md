# SmartVault v2.2.0 Benchmark Report

### C++17 Attacker & Memory-Hardness Simulator

- Generated 300 attack traces (100 `HUMAN_MISTYPE`, 100 `PROBING_PATTERN`, 100 `AUTOMATED_CRACKER`) -> `C:/Users/NICE COMPU WORLD/IdeaProjects/icpc_prep/src/Encryption_Project/smartvault-mtd/benchmarks/output/attack_traces.tsv`
- Worker threads: **4** | Peak RAM pressure: **256.0 MiB** (64 MiB/thread)

| KDF Mode | Throughput (guesses/sec) | Raw Hash Ops/sec | Peak RAM | Slowdown vs Fast CPU |
| :--- | ---: | ---: | ---: | ---: |
| Compute-Only SHA-256 (1,000 rounds/guess) | 5333.33 | 5333333 | < 0.1 MiB | 1.0x (baseline) |
| Memory-Hard Argon2-Style (64 MiB, t=3) | 19.12 | — | 256.0 MiB | **278.9x slower** |

---

### Behavioral Classifier Confusion Matrix (`MarkovSequenceAnalyzer`)

| Actual \ Predicted | `HUMAN_MISTYPE` | `PROBING_PATTERN` | `AUTOMATED_CRACKER` |
| :--- | ---: | ---: | ---: |
| `HUMAN_MISTYPE` | 72 | 0 | 28 |
| `PROBING_PATTERN` | 19 | 61 | 20 |
| `AUTOMATED_CRACKER` | 21 | 9 | 70 |

- **Total Sequences Evaluated:** 300
- **Overall Accuracy:** 67.67% (203/300)
- **Cracker Detection Rate (Exact `AUTOMATED_CRACKER`):** 70.00% (70/100)
- **Cracker Threat-Flagged Rate (`PROBING` or `CRACKER`):** 79.00% (79/100)
- **Human False-Ratchet Rate (Non-`HUMAN_MISTYPE`):** 28.00% (28/100)
- **Average Scoring Latency:** 158.44 us/sequence
