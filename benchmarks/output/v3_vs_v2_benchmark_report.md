# SmartVault V3 vs. V2 Classifier Head-to-Head Benchmark

- **Dataset:** `C:/Users/NICE COMPU WORLD/IdeaProjects/icpc_prep/src/Encryption_Project/smartvault-mtd/benchmarks/output/attack_traces.tsv` (300 sequences)
- **Note:** V3's `CREDENTIAL_TWEAKING` verdict maps to the `PROBING_PATTERN` bucket for direct 3x3 parity.

## Side-by-Side Comparison

| Metric | V2 `MarkovSequenceAnalyzer` | V3 `CredentialTweakAnalyzer` | Delta (V3 - V2) |
| :--- | ---: | ---: | ---: |
| Overall 3-Class Accuracy | 67.67% (203/300) | 71.33% (214/300) | +3.67 pp |
| Exact `AUTOMATED_CRACKER` Recall | 70.00% | 54.00% | -16.00 pp |
| Cracker Threat-Flagged Rate (`PROBING`/`TWEAKING` or `CRACKER`) | 79.00% | 82.00% | +3.00 pp |
| Human False-Ratchet Rate (Non-`HUMAN_MISTYPE`) | 28.00% | 20.00% | -8.00 pp |
| Average Scoring Latency | 66.85 us/seq | 174.71 us/seq | +107.86 us |

### V3 Behavioral Classifier Confusion Matrix (`CredentialTweakAnalyzer`)

| Actual \ Predicted | `HUMAN_MISTYPE` | `PROBING_PATTERN` (`CREDENTIAL_TWEAKING`) | `AUTOMATED_CRACKER` |
| :--- | ---: | ---: | ---: |
| `HUMAN_MISTYPE` | 80 | 8 | 12 |
| `PROBING_PATTERN` | 0 | 80 | 20 |
| `AUTOMATED_CRACKER` | 18 | 28 | 54 |

- **Total Sequences Evaluated:** 300
- **Overall Accuracy:** 71.33% (214/300)
- **Cracker Detection Rate (Exact `AUTOMATED_CRACKER`):** 54.00% (54/100)
- **Cracker Threat-Flagged Rate (`CREDENTIAL_TWEAKING` or `CRACKER`):** 82.00% (82/100)
- **Human False-Ratchet Rate (Non-`HUMAN_MISTYPE`):** 20.00% (20/100)
- **Average Scoring Latency:** 174.71 us/sequence
