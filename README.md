# SmartVault MTD

[![Latest Release](https://img.shields.io/github/v/release/souriddham-prog/smartvault-mtd)](https://github.com/souriddham-prog/smartvault-mtd/releases/latest)
[![Build & Release](https://github.com/souriddham-prog/smartvault-mtd/actions/workflows/release.yml/badge.svg)](https://github.com/souriddham-prog/smartvault-mtd/actions/workflows/release.yml)
[![Java](https://img.shields.io/badge/Java-17%2B%20LTS-orange.svg)](https://openjdk.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)]()
[![Crypto](https://img.shields.io/badge/Crypto-AES--256--GCM%20%7C%20X25519%20%7C%20Argon2id%20%7C%20HKDF-blue.svg)]()
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**SmartVault MTD** is a cross-platform desktop file vault written in pure Java (zero external runtime dependencies) that applies **Moving Target Defense (MTD)** to password-protected encryption. Instead of passively waiting for an attacker to exhaust guesses, SmartVault analyzes failed login sequences using a locally trained **Order-2 Markov model** and a **keyed Bloom filter**—dynamically wrapping the encryption key in fresh asymmetric **X25519 onion layers** when guesses converge on the password or exhibit automated cracking behavior.

---

## Key Capabilities

* **Cross-Platform & Zero Dependencies:** Runs natively on Windows, macOS, and Linux on standard **JDK 17+ LTS** (`X25519` / `Ed25519`, `javax.crypto`, `java.net.http`, Swing), applies owner-only creation permissions (`600` POSIX / `AclFileAttributeView` on Windows), and isolates state inside `~/.smartvault/v340/`.
* **PQC-Ready Algorithm Agility (`RatchetKemProvider` & `AnchorSignerProvider`):** Routes shield ratcheting (`X25519`) and audit/witness signing (`Ed25519`) through versioned `SV340` (`0x01`) interfaces as the drop-in seam for `v4.0.0` Post-Quantum `ML-KEM-768` + `ML-DSA-65` on JDK 25 LTS.
* **Fixed-Length `17,874`-Byte `SV340` Header & Pepper-Bound Bloom AEAD (`PepperedBloomFilter`):** Identical byte length across single/dual workspaces and all shield states, with a 60-byte pepper-derived AES-256-GCM Bloom blob (`0` offline dictionary tests without Share 2).
* **Shamir (2, 3) Threshold Pepper + Ed25519 Monotonic Witness (`VaultStorageV340`):** Splits the 32-byte pepper across local disk (`pepper_share_1.svp`), `FileStore`-verified external Share 2 (`CREATE_NEW` + owner-only ACLs), and a checksummed backup code (`SV32-S3-...`), paired with `external_token_share_2.svp.witness`.
* **Crash-Safe Storage, Owner-Pinned Audit & Stealth UI (`ForwardSecureAuditLogV340` / `SmartVaultV340Window`):** Fail-closed initialization and `ATOMIC_MOVE` recovery, collision-safe staged restores, concurrent-edit preservation on re-seal, `SHA-256(sealed_k0)` owner-pinned forward-secure audit logs, and display-only stealth keyword redaction.
* **C++20 Adversarial & Memory Forensics Suite (`v3.4.0`):** `500,000 / 500,000` distinct dictionary entries (`99.9998%` leaked-pepper reduction vs. `0%` without pepper), `0 / 1,000,000` Shamir single-share matches (`1,513,263 guesses/sec`), `17,874`-byte Java header CTR sanity (`0` exceptions), and `0 / 1,000` locked-arena scrubber leaks (`SecureBuffer<32>`).
* **Key-Committing Slot AEAD (`KeyCommittingAead`, V3.1–V3.4.0):** Hardens slot encryption against multi-key AES-GCM collisions (AWS-2025-032) using domain-separated HKDF-style HMAC-SHA256 subkeys, constant-time verified SHA3-256 key commitment tags (`C_key`) inside `"SV31SLOT"` envelopes, canonical path-bound AAD, and per-batch SHA3-256 commitments.
* **Offline-Resistant Honey Encryption & DTE (V3.0–V3.4.0):** Uses unauthenticated **AES-256-CTR** seed envelopes (zero `AEADBadTagException` offline oracle) feeding a pure-Java **5-gram inverse-sampling Arithmetic DTE** (`HoneyDteCodec`, with optional local LLM hook via `SMARTVAULT_LLM_URL`) and **exact byte-size matching** across `.txt`, `.json`, `.csv`, `.pdf`, and `.png`.
* **Encrypted Owner Keystore (`.svkey`) & Recovery (`SmartVaultV340Window`):** Owner X25519/Ed25519 private keys and the pinned audit root (`SHA-256(sealed_k0)`) are encrypted at rest via AES-256-GCM + Argon2id (`64 MiB`, `t=3`) under a separate Recovery Passphrase and decrypted strictly in RAM inside `~/.smartvault/keys/`.
* **5-Gram + Structural Credential-Tweaking Detector (`CredentialTweakAnalyzer`, V3.0–V3.3.1):** Pairs a `< 10 MiB` Count-Min Sketch Order-5/3/2 model and Sliding-Window Bloom Filter (`SW-Bloom`) with structural edit-script detection while forgiving ordinary QWERTY typos.

---

## Architecture & Defense Flow

```text
Failed Password Attempt
        │
        ▼
┌──────────────────────────────┐     ┌─────────────────────────────────────┐
│  Keyed Bigram Bloom Filter   │     │   Order-2 Markov Sequence Analyzer  │
│  (Sørensen–Dice Similarity)  │     │  • Avg Log-Likelihood (Laplace)     │
└──────────────┬───────────────┘     │  • Descending Prob Monotonicity     │
               │                     │  • Stem Jumps (Levenshtein >= 4)    │
               │                     │  • Next-Guess Trajectory Rollouts   │
               ▼                     └──────────────────┬──────────────────┘
       ┌────────────────────────────────────────────────┴──────────────────┐
       │                     Risk Decision Matrix (V2)                     │
       │  • AUTOMATED_CRACKER : direct >= 45% OR pred >= 60% OR jump >= 1  │
       │  • PROBING_PATTERN   : direct >= 55% OR pred >= 65%               │
       │  • HUMAN_MISTYPE     : direct >= 72% (tolerates minor typos)      │
       └────────────────────────────────┬──────────────────────────────────┘
                                        │ Threat Detected
                                        ▼
                 ┌──────────────────────────────────────────────┐
                 │  Ephemeral X25519 ECDH Ratchet (Shield +1)   │
                 │  1. Generate ephemeral X25519 keypair        │
                 │  2. SharedSecret = ECDH(EphPriv, OwnerPub)   │
                 │  3. ShiftChar = Alphabet[SHA256(SS)[0] % 64] │
                 │  4. Wrap DEK via RFC 5869 HKDF-SHA256 layer  │
                 │  5. Store EphPub in header; wipe secrets     │
                 └──────────────────────────────────────────────┘
```

For full mathematical details on the KDF chain, Bloom filter encoding, and Markov classifier thresholds, see [`docs/architecture.md`](docs/architecture.md).

---

## Evolution: V1 Prototype through V3.4.0 Release

| Dimension | V1 (`v1-prototype`) | V2 (`v2.0.0`) | V2.1 (`v2.1.0`) | V2.2 (`v2.2.0`) | V2.3 (`v2.3.0`) | V3.0 (`v3.0.0`) | V3.1 (`v3.1.0`) | V3.2 (`v3.2.0`) | V3.3 (`v3.3.0`) | V3.3.1 (`v3.3.1`) | V3.3.2 (`v3.3.2`) | V3.4.0 (`v3.4.0` Final Hardening Release, 2026-12-06) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Distribution & CI** | Manual `javac` | Manual `javac` | `SmartVault-v2.1.0.jar` + CI | `SmartVault-v2.2.0.jar` + C++17 benchmarks | `SmartVault-v2.3.0.jar` + `V23SecuritySelfTest` | `SmartVault-v3.0.0.jar` + `V30SecuritySelfTest` | `SmartVault-v3.1.0.jar` + `V31SecuritySelfTest` | `SmartVault-v3.2.0.jar` + `V32SecuritySelfTest` | `SmartVault-v3.3.0.jar` + `V33SecuritySelfTest` | `SmartVault-v3.3.1.jar` + `V331SecuritySelfTest` | `SmartVault-v3.3.2.jar` + `V332SecuritySelfTest` | `SmartVault-v3.4.0.jar` + `V340SecuritySelfTest` + in-CI C++20 evaluation artifact |
| **Protected Scope** | Single file | Multi-file | Live manager | `~/.smartvault/v22/vault_v22.header` | `~/.smartvault/v23/vault_v23.header` | `~/.smartvault/v3/vault_v3.header` | Zero-plaintext metadata | Fixed dual-workspace V3.2 | Pepper-bound 60-byte Bloom AEAD | `~/.smartvault/v331/` hardened workspace | `~/.smartvault/v332/` hardened workspace | **`~/.smartvault/v340/`:** fail-closed init + atomic-move recovery, collision-safe staged restore, concurrent-edit re-seal preservation, and display-only stealth redaction |
| **External Share 2** | None | None | None | None | None | None | None | Optional location | Shamir pepper | Enforced external Share 2 | `FileStore`-verified external Share 2 | `FileStore`-verified external Share 2 with Ed25519-signed monotonic rollback witness |
| **Slot Integrity & Plaintext Safety** | Direct writes | Direct writes | Atomic `.tmp` | Atomic `.tmp` | Atomic `.tmp` + ACL | OS ACL | OS ACL | OS ACL | Locked-RAM scrubber | Pepper-bound manifest MAC + path AAD | Full AEAD pre-delete verification | Full AEAD pre-delete verification plus collision-safe staged restore without post-delete rollback |
| **Audit & State** | None | None | None | None | Honey audit | Canary + chain | Forward-secure chain | Coercion audit | V3.3 Bloom hardening | `ForwardSecureAuditLogV331` | Owner-pinned `ForwardSecureAuditLogV332` | Owner-pinned Ed25519-signed audit root (`SHA-256(sealed_k0)`) with single-record atomic append journal and zero password-derived hashes in coercion entries |
| **Shield & Attempt State** | Basic lockout | PBKDF2 | Atomic attempt | Argon2id | Persistent pepper state | CTR + attempt state | Persistent audit state | Persistent dual state | Pepper-bound Bloom | MAC-authenticated attempt accounting | `gen + 1` re-sealing + decoupled visible shield transitions | `gen + 1` re-sealing with pre-check MAC-authenticated attempt accounting and decoupled visible shield transitions |
| **C++20 Evaluation** | None | None | None | None | None | None | None | C++17/C++20 suite | C++20 suite | C++20 suite | v3.3.2 report | **500000/500000 distinct**, 33751 guesses/sec, matching bucket 1, 99.9998% reduction, $I(PW;B,K)=18.9316$ bits, unbiased intersection-numerator sanity (bias -0.00868 bits at q=0), 0/1000000 Share-2 matches, real Java 17874-byte SV340 header sanity, and 0/1000 scoped scrubber matches |

---

## Quick Start (Windows, macOS & Linux)

### Prerequisites
* **JDK 17 or newer** (`java -version` / `javac -version`). No Maven, Gradle, or external JARs required.
* *(Optional)* Place a password wordlist (e.g., `rockyou.txt` renamed to `passwords.txt`) in `~/.smartvault/datasets/` (or set `SMARTVAULT_DATASETS`). If absent, SmartVault generates a starter wordlist automatically.

### Option 1: Download & Run the Executable JAR (`SmartVault-v3.4.0.jar`)

1. Download `SmartVault-v3.4.0.jar` from the [Latest GitHub Release](https://github.com/souriddham-prog/smartvault-mtd/releases/latest).
2. Launch the V3.4.0 final hardening release. It uses the dedicated `~/.smartvault/v340/` directory:

```bash
java -jar SmartVault-v3.4.0.jar
```

### Option 2: Build the JAR from Source

**macOS / Linux:**
```bash
chmod +x scripts/build-jar-v340.sh
./scripts/build-jar-v340.sh

# Launch the packaged V3.4.0 Vault GUI
java -jar dist/SmartVault-v3.4.0.jar

# Optional: Run the RFC 9106 Argon2id and V2.3–V3.4.0 Security self-tests
java -cp out com.smartvault.v2.Argon2idSelfTest
java -cp out com.smartvault.v2.V23SecuritySelfTest
java -cp out com.smartvault.v3.V30SecuritySelfTest
java -cp out com.smartvault.v3.V31SecuritySelfTest
java -cp out com.smartvault.v3.V32SecuritySelfTest
java -cp out com.smartvault.v3.V33SecuritySelfTest
java -cp out com.smartvault.v3.V331SecuritySelfTest
java -cp out com.smartvault.v3.V332SecuritySelfTest
java -cp out com.smartvault.v3.V340SecuritySelfTest
```

**Windows (PowerShell):**
```powershell
.\scripts\build-jar-v340.ps1

# Launch the packaged V3.4.0 Vault GUI
java -jar dist\SmartVault-v3.4.0.jar

# Optional: Run the RFC 9106 Argon2id and V2.3–V3.4.0 Security self-tests
java -cp out com.smartvault.v2.Argon2idSelfTest
java -cp out com.smartvault.v2.V23SecuritySelfTest
java -cp out com.smartvault.v3.V30SecuritySelfTest
java -cp out com.smartvault.v3.V31SecuritySelfTest
java -cp out com.smartvault.v3.V32SecuritySelfTest
java -cp out com.smartvault.v3.V33SecuritySelfTest
java -cp out com.smartvault.v3.V331SecuritySelfTest
java -cp out com.smartvault.v3.V332SecuritySelfTest
java -cp out com.smartvault.v3.V340SecuritySelfTest
```

### Compile & Run V1 / V2 (Historical & Legacy CLI)

```bash
# V1 Prototype
javac -d out v1-prototype/src/com/smartvault/v1/*.java
java -cp out com.smartvault.v1.SmartVaultWindow
java -cp out com.smartvault.v1.OwnerResolver

# V2 Offline Owner Resolver CLI (compatible with V2.0–V2.2 headers)
java -cp out com.smartvault.v2.OwnerResolverV2 ~/.smartvault/v22/vault_v22.header
```

### Configuration via Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SMARTVAULT_HOME` | `~/.smartvault` | Root directory for vault headers, encrypted slots, threshold shares, audit logs, and `.svkey` key backups |
| `SMARTVAULT_DATASETS` | `$SMARTVAULT_HOME/datasets` | Directory containing `passwords.txt` and compiled `.bin` caches |
| `SMARTVAULT_PEPPER` | `~/.smartvault_v31.pepper` (V3.1) / `~/.smartvault_v3.pepper` (V3.0) | External application pepper for V2.3–V3.1 (V3.2–V3.4.0 use Shamir (2, 3) `.svp` / backup shares instead) |
| `SMARTVAULT_CANARY_URL` | `https://telemetry-gateway.internal/v1/hooks` | Optional owner-configured base URL for V3.0–V3.2 canary tripwires & silent coercion webhooks |
| `SMARTVAULT_LLM_URL` | *(Unset / Offline)* | Optional local OpenAI-compatible endpoint (e.g., Ollama/Jan) for DTE prose |
| `SMARTVAULT_LLM_MODEL` | *(Unset / Offline)* | Model name used when `SMARTVAULT_LLM_URL` is configured |

### Demo Walkthrough
1. **Initialize:** Launch `SmartVaultV340Window`, select primary (and optional alternate) files, set workspace passwords and an Argon2id Recovery Passphrase, and place Share 2 on a separate external `FileStore` (with physical-separation attestation). Plaintext files are AEAD-verified, encrypted into `~/.smartvault/v340/`, and removed only after commit verification.
2. **Simulate an Attack:** Enter wrong passwords with Share 2 (or Share 3). Observe pre-check MAC-authenticated attempt counting and uniform X25519 ratcheting to **Shield Level 1+** without leaking similarity scores or internal session state.
3. **Recover as Owner:** Click **Recover Suffix...** to decrypt `owner_private_key_v340.svkey` strictly in RAM and compute the X25519 shift suffix from `vault_v340.header`, then unlock using `<BasePassword><ShiftSuffix>`. Use `Ctrl+Shift+V` to run owner-pinned + Ed25519-signed audit verification.
4. **Edit & Re-Lock:** Edit restored plaintext files and click **Re-Lock** to re-seal into bumped `gen + 1` slots with concurrent-edit protection.

---

## Benchmarks & Empirical Evaluation

SmartVault includes a standalone **C++17 Attacker & Memory-Hardness Simulator** (`benchmarks/cpp-attacker-sim/attacker_sim.cpp`) and JVM classifier evaluators (`ClassifierBenchmark.java` and `V3VsV2ClassifierBenchmark.java`):

### V3.4.0 C++20 Security Evaluation (Verified)

| Metric | Value |
| :--- | ---: |
| Unique dictionary entries | 500000 / 500000 distinct |
| Public-filter throughput | 33751 guesses/sec |
| Matching candidate bucket | 1 |
| Candidate reduction | 99.9998% |
| Empirical $I(PW;B,K)$ | 18.9316 bits |
| Pepper-protected AEAD without pepper | 0 offline candidate tests; 0% reduction |
| Share-2 guessing | 0 / 1000000 matches at 1513263 guesses/sec |
| Java SV340 header sanity | 17874-byte single/dual headers; entropy 7.98923 / 7.98800; chi-square 274.04252 / 296.01320; 100000 CTR guesses each; 0 exceptions |
| Locked-RAM scoped scrubber | 0 / 1000 residual matches (`SecureBuffer<32>`), baseline 1000 / 1000 |

Detailed source: `benchmarks/output/cpp_v340_eval_report.md`.

* **Memory-Hardness (4-thread C++17):** Compute-only SHA-256 (1,000 rounds/guess, `< 0.1 MiB` RAM) runs at **5,333.33 guesses/sec** vs. **19.12 guesses/sec** for Argon2-style 64 MiB/thread (**256.0 MiB** peak RAM) — a **278.9x slowdown**.

### V3 vs. V2 Classifier Head-to-Head (300 Traces, JVM)

| Metric | V2 (`MarkovSequenceAnalyzer`) | V3 (`CredentialTweakAnalyzer`) | Delta |
| :--- | ---: | ---: | ---: |
| **Overall 3-Class Accuracy** | 67.67% | **71.33%** | **+3.67 pp** |
| **Cracker Threat-Flagged Rate** | 79.00% | **82.00%** | **+3.00 pp** |
| **Probing / Tweaking Catch Rate** | 81.00% (19/100 missed as human) | **100.00%** (0/100 missed as human) | **+19.00 pp** |
| **Human False-Ratchet Rate** | 28.00% | **20.00%** | **-8.00 pp** |
| **Average Scoring Latency** | 66.85 µs/seq | 174.71 µs/seq | +107.86 µs |

See [`docs/architecture.md`](docs/architecture.md) for the full V3 3x3 confusion matrix and architectural details. To reproduce locally (requires JDK 17+ and `g++` or `clang++` with C++17 support):

**macOS / Linux:**
```bash
# Head-to-head V3 vs. V2 classifier comparison
chmod +x benchmarks/run-v3-comparison.sh
./benchmarks/run-v3-comparison.sh

# Full C++17 memory-hardness + V2 classifier benchmark
chmod +x benchmarks/run-benchmark.sh
./benchmarks/run-benchmark.sh
```

**Windows (PowerShell):**
```powershell
# Head-to-head V3 vs. V2 classifier comparison
.\benchmarks\run-v3-comparison.ps1

# Full C++17 memory-hardness + V2 classifier benchmark
.\benchmarks\run-benchmark.ps1
```

---

## Threat Model & Design Notes

* **Defense Against GPU/CUDA Offline Cracking:** SmartVault `v3.4.0` combines an **Argon2id 64 MiB (`t=3`)** core KDF, Shamir (2, 3) threshold pepper reconstruction (`pepper_share_1.svp` + external Share 2), and online Moving Target X25519 ratcheting (`RatchetKemProvider`) so disk-only captures yield `0` offline dictionary tests.
* **Air-Gapped Key Hygiene:** Initialization encrypts `owner_private_key_v340.svkey` under Argon2id + AES-256-GCM inside `~/.smartvault/keys/` (containing the owner's KEM private key, Ed25519 anchor signing key, and pinned `SHA-256(sealed_k0)` audit root). Store your Share 3 recovery token and `.svkey` backup offline.
* **Per-Layer Entropy:** Each shield layer adds 1 character from a 64-character alphabet (6 bits per layer). Its role is to invalidate an attacker's active guessing trajectory before the 5-attempt lockout cryptographically shreds key material, not to replace strong base password entropy.
* **Host-Level Rollback Protection:** `v3.4.0` pairs external Share 2 (`external_token_share_2.svp`) with an **Ed25519-signed monotonic witness** (`external_token_share_2.svp.witness`) verified and advanced on unlock, ratchet, and audit append so whole-disk host snapshot rollbacks are detected whenever Share 2 resides on physically independent media. See [`docs/threat-model.md`](docs/threat-model.md) for the full threat model and trust boundaries.

---

## Release Notes: V3.3 

* **Pepper-Bound AEAD Bloom Filter (`PepperedBloomFilter`, V3.3):** Removes plaintext `(K_BF, B)` from the header, derives `K_BF` and `K_enc` with HKDF from the reconstructed Shamir pepper, and stores a fixed 60-byte AES-256-GCM blob so single and dual workspace headers are each exactly `16,874` bytes.
* **C++20 Adversarial & Memory Forensics Suite (V3.3):** The zero-dependency `benchmarks/cpp-attacker-sim/` suite evaluates offline Bloom leakage, Shamir single-share guessing, and locked-RAM scrubbing with C++20.

## Release Notes: V3.3.1 (2026-12-05)

* **V3.3.1 Hardening:** Uses its own `~/.smartvault/v331/` workspace with enforced external Share 2 storage and crash-safe, overwrite-protected atomic initialization.
* **Integrity Binding:** Adds a pepper-bound manifest MAC and path-bound slot AAD so manifest content and individual encrypted slot paths are cryptographically authenticated.
* **State & Recovery:** Persists failed-attempt accounting, wires X25519 ratcheting and owner recovery into the release flow, and adds owner-verifiable `ForwardSecureAuditLogV331` evidence.
* **C++20 Evaluation:** `benchmarks/output/cpp_v331_eval_report.md` reports 99.9998% v3.2 offline candidate reduction versus 0% for v3.3.1, 0/1,000,000 Shamir single-share matches at 1,651,280 guesses/sec, 16,874-byte single/dual header entropy checks, and 0/1,000 residual matches in the locked test arena.

## Release Notes: V3.3.2 (2026-12-05)

* **Final Workspace Hardening:** Uses `~/.smartvault/v332/` with fixed 17,505-byte padded headers and no automatic migration from earlier workspace directories.
* **External Share 2:** `FileStore` verifies external Share 2 storage and writes it directly in memory with `StandardOpenOption.CREATE_NEW`.
* **Authenticated Slot Replacement:** Full AEAD slot decryption is verified before plaintext deletion; no post-delete rollback or hidden plaintext fallback is claimed.
* **Owner-Pinned Audit Journal:** `ForwardSecureAuditLogV332` is pinned with `SHA-256(sealed_k0)` and appends one record atomically, while coercion entries contain no password-derived hashes.
* **Persistent Shield State:** Generation-based re-sealing (`gen + 1`) uses pre-check MAC-authenticated attempt accounting and decouples internal ratchet state from visible shield transitions.
* **C++20 Evaluation:** `benchmarks/output/cpp_v332_eval_report.md` reports 500,000 / 500,000 distinct dictionary entries, 82,389 guesses/sec, $I(PW;B,K)=18.9316$ bits, an unbiased one-sided DP sweep, 0/1,000,000 Share-2 matches, 17,505-byte real Java single/dual header CTR sanity with 0 exceptions, and 0/1,000 residual matches in the scoped locked-arena scrubber check.

## Release Notes: V3.4.0 (2026-12-06)

* **Final Hardening Workspace:** Uses dedicated `~/.smartvault/v340/` storage with fail-closed initialization and atomic-move recovery.
* **Share-2 Monotonic Witness:** Extends external Share 2 handling with an Ed25519-signed monotonic rollback witness and owner-pinned audit root verification.
* **Restore/Re-Seal Safety:** Adds collision-safe staged restore, concurrent-edit preservation on re-seal, and full AEAD verification before plaintext deletion.
* **Stealth & Logging:** Keeps display-only stealth redaction and records coercion entries without password-derived hashes.
* **C++20 Evaluation (`cpp_v340_eval_report.md`):** 500000/500000 distinct dictionary entries, 33751 guesses/sec, matching bucket 1, 99.9998% candidate reduction, empirical $I(PW;B,K)=18.9316$ bits, estimator sanity bias -0.00868 bits at q=0 over 200000 draws, 0/1000000 Share-2 matches at 1513263 guesses/sec, real Java 17874-byte SV340 single/dual header CTR sanity with 0 exceptions, and 0/1000 residual locked-arena scrubber matches.

## Acknowledgments
SmartVault is inspired by the need for robust, user-friendly security tools that empower users to protect their digital assets against evolving threats. We acknowledge the contributions of the open-source community and the valuable feedback from our users that have helped shape the development of SmartVault.

---

## License
SmartVault is released under the MIT License. See `LICENSE` for details.
