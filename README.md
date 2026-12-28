# SmartVault MTD

[![Latest Release](https://img.shields.io/github/v/release/souriddham-prog/smartvault-mtd)](https://github.com/souriddham-prog/smartvault-mtd/releases/latest)
[![Build & Release](https://github.com/souriddham-prog/smartvault-mtd/actions/workflows/release.yml/badge.svg)](https://github.com/souriddham-prog/smartvault-mtd/actions/workflows/release.yml)
[![Java](https://img.shields.io/badge/Java-25%2B%20LTS-orange.svg)](https://openjdk.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)]()
[![Crypto](https://img.shields.io/badge/Crypto-AES--256--GCM%20%7C%20ML--KEM--768%20%7C%20ML--DSA--65%20%7C%20Argon2id-blue.svg)]()
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**SmartVault MTD** is a cross-platform desktop file vault written in pure Java (zero external runtime dependencies) that applies **Moving Target Defense (MTD)** to password-protected encryption. Instead of passively waiting for an attacker to exhaust guesses, SmartVault analyzes failed login sequences using a locally trained **Order-2 Markov model** and a **keyed Bloom filter**—dynamically wrapping the encryption key in fresh asymmetric **X25519 onion layers** when guesses converge on the password or exhibit automated cracking behavior.

---

## Key Capabilities

* **Cross-Platform & Zero Dependencies (`v4.0.0`):** Runs natively on Windows, macOS, and Linux on standard **JDK 25+ LTS** (`ML-KEM-768` / `ML-DSA-65` / `X25519` / `Ed25519` / `HKDF-SHA256`, `javax.crypto`, Swing; zero external JARs), enforces owner-only creation permissions (`600` POSIX / `AclFileAttributeView` on Windows), and isolates state inside `~/.smartvault/v400/` (no automatic migration from earlier versions).
* **O(1)-Space Hybrid Post-Quantum Ratchet (`HybridKemProviderV400`):** Performs a single **Hybrid `X25519 + ML-KEM-768`** encapsulation at setup (`Shield 0`, `IKM = ss_x25519 || ss_mlkem || ct_mlkem || pk_x25519` → `R_0`) and advances symmetrically via `R_{t+1} = HKDF-Expand(R_t, "SV400-RATCHET" || t)` — deriving `shiftChar` from `R_t` before wiping `R_t` — keeping the serialized `SV400` (`0x02`) header strictly constant at **`26,995` bytes** across single/dual workspaces and all shield levels.
* **Hybrid `Ed25519 + ML-DSA-65` Audit & Monotonic Witness (`HybridAnchorSignerV400`):** Dual-signs both the owner-pinned audit root (`SHA-256(sealed_k0) || genesisHash`) and the external Share 2 rollback witness (`external_token_share_2.svp.witness`). Verification runs both verifiers without short-circuiting and rejects tampering if either signature fails.
* **RBI Q-SAFE / SETU Annex III Living CBOM (`CbomExporterV400`):** Built-in zero-dependency JSON and CSV CBOM exporter covering Domains A–E (inventory, key/ciphertext/signature sizes, KDF parameters, algorithm suite `0x02`, rotation timestamp, and Mosca's Inequality shelf-life risk tags: `SHORT` / `MEDIUM` / `LONG`).
* **Shamir (2, 3) Threshold Pepper, Unlock-Time `FileStore` Check & Stealth UI (`VaultStorageV400` / `SmartVaultV400Window`):** Splits the 32-byte pepper across local Share 1, `FileStore`-verified external Share 2 (re-verified at both initialization and unlock), and backup Share 3 (`SV32-S3-...`); uses a neutral window title (`SmartVault`), unconditional alternate workspace routing, display-only stealth redaction, and strictly offline AES-256-CTR fallback sessions (zero HTTP/LLM POSTs).
* **C++20 Adversarial & Page-Aligned Memory Forensics Suite (`v4.0.0`):** `500,000 / 500,000` distinct dictionary entries (`68,497 guesses/sec`, `99.9998%` leaked-pepper reduction vs. `0%` without pepper), `0 / 1,000,000` Shamir single-share matches (`1,235,738 guesses/sec`), `26,995`-byte real Java `SV400` header CTR sanity (`0` exceptions), and `0 / 1,000` residual matches in the 4 KiB page-aligned `VirtualLock`/`mlock` scrubber probe (`44/1,000` distinct locked pages under OS quota, `3,679.3 ns/op`).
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

## Evolution: V1 Prototype through V4.0.0 Release

| Dimension | V1 (`v1-prototype`) | V2 (`v2.0.0`) | V2.1 (`v2.1.0`) | V2.2 (`v2.2.0`) | V2.3 (`v2.3.0`) | V3.0 (`v3.0.0`) | V3.1 (`v3.1.0`) | V3.2 (`v3.2.0`) | V3.3 (`v3.3.0`) | V3.3.1 (`v3.3.1`) | V3.3.2 (`v3.3.2`) | V3.4.0 (`v3.4.0`, 2026-12-06) | V4.0.0 (`v4.0.0` Post-Quantum Core, 2026-12-28) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Distribution & CI** | Manual `javac` | Manual `javac` | `SmartVault-v2.1.0.jar` + CI | `SmartVault-v2.2.0.jar` + C++17 benchmarks | `SmartVault-v2.3.0.jar` + `V23SecuritySelfTest` | `SmartVault-v3.0.0.jar` + `V30SecuritySelfTest` | `SmartVault-v3.1.0.jar` + `V31SecuritySelfTest` | `SmartVault-v3.2.0.jar` + `V32SecuritySelfTest` | `SmartVault-v3.3.0.jar` + `V33SecuritySelfTest` | `SmartVault-v3.3.1.jar` + `V331SecuritySelfTest` | `SmartVault-v3.3.2.jar` + `V332SecuritySelfTest` | `SmartVault-v3.4.0.jar` + `V340SecuritySelfTest` + C++20 artifact | **`SmartVault-v4.0.0.jar` (Temurin 25 LTS) + `V400SecuritySelfTest` + C++20 v4.0.0 artifact** |
| **Protected Scope** | Single file | Multi-file | Live manager | `~/.smartvault/v22/vault_v22.header` | `~/.smartvault/v23/vault_v23.header` | `~/.smartvault/v3/vault_v3.header` | Zero-plaintext metadata | Fixed dual-workspace V3.2 | Pepper-bound 60-byte Bloom AEAD | `~/.smartvault/v331/` hardened workspace | `~/.smartvault/v332/` hardened workspace | `~/.smartvault/v340/` hardened classical capstone | **`~/.smartvault/v400/`:** O(1) `SV400` (`0x02`) `26,995`-byte header, hybrid `X25519+ML-KEM-768` ratchet, offline fallback (0 HTTP), and Annex III CBOM |
| **External Share 2** | None | None | None | None | None | None | None | Optional location | Shamir pepper | Enforced external Share 2 | `FileStore`-verified external Share 2 | `FileStore`-verified + Ed25519 witness | **`FileStore`-verified at init & unlock + Hybrid `Ed25519+ML-DSA-65` witness** |
| **Slot Integrity & Plaintext Safety** | Direct writes | Direct writes | Atomic `.tmp` | Atomic `.tmp` | Atomic `.tmp` + ACL | OS ACL | OS ACL | OS ACL | Locked-RAM scrubber | Pepper-bound manifest MAC + path AAD | Full AEAD pre-delete verification | Collision-safe staged restore + concurrent-edit re-seal | **All v3.4.0 invariants + witness sync on re-lock** |
| **Audit & State** | None | None | None | None | Honey audit | Canary + chain | Forward-secure chain | Coercion audit | V3.3 Bloom hardening | `ForwardSecureAuditLogV331` | Owner-pinned `ForwardSecureAuditLogV332` | Owner-pinned Ed25519-signed audit root | **Owner-pinned Hybrid `Ed25519+ML-DSA-65` audit root + `k_0` sealed via `X25519+ML-KEM-768`** |
| **Shield & Attempt State** | Basic lockout | PBKDF2 | Atomic attempt | Argon2id | Persistent pepper state | CTR + attempt state | Persistent audit state | Persistent dual state | Pepper-bound Bloom | MAC-authenticated attempt accounting | `gen + 1` re-sealing + decoupled visible shield transitions | Pre-check MAC + decoupled visible shield transitions | **O(1) Hybrid `X25519+ML-KEM-768` ratchet (`R_t -> R_{t+1}`) + neutral title + unconditional dual routing** |
| **C++20 Evaluation** | None | None | None | None | None | None | None | C++17/C++20 suite | C++20 suite | C++20 suite | v3.3.2 report | 500000/500000 distinct, 33751 guesses/sec, 17874B SV340 header, 0/1000 leaks | **500000/500000 distinct, 68497 guesses/sec, 99.9998% reduction, bias -0.00868 bits, 0/1000000 Share-2 matches (1235738/s), 26995B SV400 header (0 exc.), 4 KiB page-aligned scrubber 0/1000 residual (44/1000 locked, 3679.3 ns/op)** |

---

## Quick Start (Windows, macOS & Linux)

### Prerequisites
* **JDK 25 LTS or newer** for `v4.0.0` (`--release 25`, native `ML-KEM-768`, `ML-DSA-65`, and `HKDF-SHA256`). Legacy `v1`–`v3.4.0` modules still compile cleanly with `--release 17` under Temurin 25 LTS. No Maven, Gradle, or external JARs required.
* *(Optional)* Place a password wordlist (e.g., `rockyou.txt` renamed to `passwords.txt`) in `~/.smartvault/datasets/` (or set `SMARTVAULT_DATASETS`). If absent, SmartVault generates a starter wordlist automatically.

### Option 1: Download & Run the Executable JAR (`SmartVault-v4.0.1.jar`)

1. Download `SmartVault-v4.0.1.jar` from the [Latest GitHub Release](https://github.com/souriddham-prog/smartvault-mtd/releases/latest).
2. Launch the V4.0.1 Post-Quantum patch release. It uses the dedicated `~/.smartvault/v400/` directory and `SV400` wire format:

```bash
java -jar SmartVault-v4.0.1.jar
```

### Option 2: Build the JAR from Source

**macOS / Linux:**
```bash
chmod +x scripts/build-jar-v401.sh
./scripts/build-jar-v401.sh

# Launch the packaged V4.0.1 Vault GUI
java -jar dist/SmartVault-v4.0.1.jar

# Optional: Run the RFC 9106 Argon2id and V2.3–V4.0.1 Security self-tests
java -cp out com.smartvault.v2.Argon2idSelfTest
java -cp out com.smartvault.v2.V23SecuritySelfTest
java -cp out com.smartvault.v3.V30SecuritySelfTest
java -cp out com.smartvault.v3.V31SecuritySelfTest
java -cp out com.smartvault.v3.V32SecuritySelfTest
java -cp out com.smartvault.v3.V33SecuritySelfTest
java -cp out com.smartvault.v3.V331SecuritySelfTest
java -cp out com.smartvault.v3.V332SecuritySelfTest
java -cp out com.smartvault.v3.V340SecuritySelfTest
java -cp out/v4 com.smartvault.v4.V400SecuritySelfTest
java -cp out/v4 com.smartvault.v4.V401SecuritySelfTest
```

**Windows (PowerShell):**
```powershell
.\scripts\build-jar-v401.ps1

# Launch the packaged V4.0.1 Vault GUI
java -jar dist\SmartVault-v4.0.1.jar

# Optional: Run the RFC 9106 Argon2id and V2.3–V4.0.1 Security self-tests
java -cp out com.smartvault.v2.Argon2idSelfTest
java -cp out com.smartvault.v2.V23SecuritySelfTest
java -cp out com.smartvault.v3.V30SecuritySelfTest
java -cp out com.smartvault.v3.V31SecuritySelfTest
java -cp out com.smartvault.v3.V32SecuritySelfTest
java -cp out com.smartvault.v3.V33SecuritySelfTest
java -cp out com.smartvault.v3.V331SecuritySelfTest
java -cp out com.smartvault.v3.V332SecuritySelfTest
java -cp out com.smartvault.v3.V340SecuritySelfTest
java -cp out\v4 com.smartvault.v4.V400SecuritySelfTest
java -cp out\v4 com.smartvault.v4.V401SecuritySelfTest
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
| `SMARTVAULT_PEPPER` | `~/.smartvault_v31.pepper` (V3.1) / `~/.smartvault_v3.pepper` (V3.0) | External application pepper for V2.3–V3.1 (V3.2–V4.0.0 use Shamir (2, 3) `.svp` / backup shares instead) |
| `SMARTVAULT_CANARY_URL` | `https://telemetry-gateway.internal/v1/hooks` | Optional owner-configured base URL for V3.0–V3.2 canary tripwires & silent coercion webhooks |
| `SMARTVAULT_LLM_URL` | *(Unset / Offline)* | Optional local OpenAI-compatible endpoint for legacy V3.x DTE prose (**disabled/unused in V4.0.0** — zero HTTP POST calls) |
| `SMARTVAULT_LLM_MODEL` | *(Unset / Offline)* | Model name used when `SMARTVAULT_LLM_URL` is configured (legacy V3.x only) |

### Demo Walkthrough
1. **Initialize:** Launch `SmartVaultV400Window`, select primary (and optional alternate) files, set workspace passwords and an Argon2id Recovery Passphrase, and place Share 2 on a separate external `FileStore` (with physical-separation attestation). Plaintext files are AEAD-verified, encrypted into `~/.smartvault/v400/`, and removed only after commit verification.
2. **Simulate an Attack:** Enter wrong passwords with Share 2 (or Share 3). Observe pre-check MAC-authenticated attempt counting and uniform O(1) Hybrid `X25519 + ML-KEM-768` ratcheting (`R_t -> R_{t+1}`) without leaking similarity scores or internal session state.
3. **Recover & Verify as Owner:** Click **Recover Suffix...** to decrypt `owner_private_key_v400.svkey` strictly in RAM and compute the hybrid shift suffix from `vault_v400.header`, then unlock using `<BasePassword><ShiftSuffix>`. Use `Ctrl+Shift+V` to run owner-pinned + hybrid `Ed25519 + ML-DSA-65` audit verification, and **File → Export Annex III CBOM...** (or **Export CBOM...**) for JSON/CSV compliance exports.
4. **Edit & Re-Lock:** Edit restored plaintext files and click **Re-Lock** to re-seal into bumped `gen + 1` slots with concurrent-edit protection and synchronized witness advancement.

---

## Benchmarks & Empirical Evaluation

SmartVault includes a standalone **C++17 Attacker & Memory-Hardness Simulator** (`benchmarks/cpp-attacker-sim/attacker_sim.cpp`) and JVM classifier evaluators (`ClassifierBenchmark.java` and `V3VsV2ClassifierBenchmark.java`):

### V4.0.0 C++20 Security Evaluation (Verified)

| Metric | Value |
| :--- | ---: |
| Unique dictionary entries | 500000 / 500000 distinct |
| Public-filter throughput | 68497 guesses/sec |
| Matching candidate bucket | 1 |
| Candidate reduction | 99.9998% |
| Empirical $I(PW;B,K)$ | 18.9316 bits |
| Estimator sanity (`q=0`, 200000 draws) | intersection-numerator bias `-0.00868` bits (tolerance `0.06`) |
| Pepper-protected AEAD without pepper | 0 offline candidate tests; 0% reduction |
| Share-2 guessing | 0 / 1000000 matches at 1235738 guesses/sec (`PASS`) |
| Java SV400 header sanity | 26995-byte single/dual headers; entropy 7.99203 / 7.99200; chi-square 299.56922 / 299.72095 (255 df); 100000 CTR guesses each; 0 exceptions (checksum `14302461727095273251`) |
| Page-aligned memory scrubber (`VirtualLock`/`mlock`) | 1000 trials; 44/1000 distinct locked 4 KiB pages; 0 residual matches (`PASS`); 3679.3 ns/op |

Detailed source: `benchmarks/output/cpp_v400_eval_report.md`.

### V3.4.0 C++20 Security Evaluation (Historical Baseline)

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

* **Defense Against Classical & Harvest-Now-Decrypt-Later Attacks:** SmartVault `v4.0.0` combines an **Argon2id 64 MiB (`t=3`)** core KDF, Shamir (2, 3) threshold pepper reconstruction (`pepper_share_1.svp` + external Share 2, re-verified at unlock), and an O(1)-space **Hybrid `X25519 + ML-KEM-768`** ratchet (`HybridKemProviderV400`) so disk-only captures yield `0` offline dictionary tests and resist future CRQC recovery of setup capsules.
* **Air-Gapped Key Hygiene:** Initialization encrypts `owner_private_key_v400.svkey` under Argon2id + AES-256-GCM inside `~/.smartvault/keys/` (containing hybrid `X25519 + ML-KEM-768` KEM private keys, hybrid `Ed25519 + ML-DSA-65` anchor signing keys, and the pinned `SHA-256(sealed_k0)` audit root). Store your Share 3 recovery token and `.svkey` backup offline.
* **Per-Layer Entropy:** Each shield layer adds 1 character from a 64-character alphabet (6 bits per layer). Its role is to invalidate an attacker's active guessing trajectory before the 5-attempt lockout cryptographically shreds key material, not to replace strong base password entropy.
* **Host-Level Rollback Protection:** `v4.0.0` pairs external Share 2 (`external_token_share_2.svp`) with a **Hybrid `Ed25519 + ML-DSA-65`-signed monotonic witness** (`external_token_share_2.svp.witness`) verified and advanced on unlock, ratchet, re-seal, and audit append so whole-disk host snapshot rollbacks are detected whenever Share 2 resides on physically independent media. See [`docs/threat-model.md`](docs/threat-model.md) for the full threat model and trust boundaries.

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

## Release Notes: V4.0.0 (2026-12-28)

* **Post-Quantum Core (`v4-core`, JDK 25+ LTS / Temurin 25 CI):** Compiles with `--release 25` (zero external JARs) using dedicated `~/.smartvault/v400/` storage and `SV400\0\0\0` headers tagged with algorithm suite `0x02` (`Hybrid-X25519-MLKEM768+Ed25519-MLDSA65`).
* **O(1)-Space Hybrid `X25519 + ML-KEM-768` Ratchet (`HybridKemProviderV400`):** Single setup encapsulation (`R_0`) followed by symmetric `HKDF-Expand` ratcheting (`R_{t+1} = HKDF-Expand(R_t, "SV400-RATCHET" || t)`) and fixed `26,995`-byte header size across single/dual workspaces and all shield levels.
* **Hybrid `Ed25519 + ML-DSA-65` Audit & Witness Signatures (`HybridAnchorSignerV400`):** Non-short-circuiting dual signatures over both the owner-pinned audit root (`SHA-256(sealed_k0) || genesisHash`) and the external Share 2 monotonic rollback witness (kept synchronized across unlocks, ratchets, re-seals, and audit appends).
* **Living CBOM Exporter (`CbomExporterV400`):** Zero-dependency RBI Q-SAFE / SETU Annex III (Domains A–E) JSON and CSV export built directly into `SmartVaultV400Window`, reporting key/ciphertext/signature sizes, KDF parameters, rotation timestamps, and Mosca risk tags (`SHORT` / `MEDIUM` / `LONG`).
* **Audit Fixes:** Unlock-time Share 2 `FileStore` separation re-verification, neutral window title (`SmartVault`), unconditional alternate workspace routing, zero HTTP/LLM POSTs (purely offline AES-256-CTR fallback), and literal `FIXED_HEADER_BYTES == 26995` assertions in `V400SecuritySelfTest`.
* **C++20 Evaluation (`cpp_v400_eval_report.md`):** 500000/500000 distinct dictionary entries, 68497 guesses/sec, matching bucket 1, 99.9998% candidate reduction, empirical $I(PW;B,K)=18.9316$ bits, estimator sanity bias `-0.00868` bits (`q=0`, 200000 draws), 0/1000000 Share-2 matches at 1235738 guesses/sec, 26995-byte real Java `SV400` single/dual header CTR sanity (entropy `7.99203`/`7.99200`, chi-square `299.56922`/`299.72095`, 100000 CTR guesses each, `0` exceptions, checksum `14302461727095273251`), and 4 KiB page-aligned `VirtualLock`/`mlock` scrubber probe with `0/1000` residual matches (`44/1000` distinct locked pages, `3679.3 ns/op`).

## Release Notes: V4.0.1 (2026-12-28)

* **Fail-Closed CBOM Rotation Timestamp Guard (`VaultStorageV401` / `SmartVaultV401Window`):** Both JSON and CSV CBOM export paths reject uninitialized or missing timestamps (`h == null || h.rotationEpochMillis <= 0`) with `IOException("No recorded rotation timestamp is available for export.")` instead of falling back to `Instant.now()`. Verified by `V401SecuritySelfTest` alongside all `v4.0.0` invariants (`SV400` wire format, `FIXED_HEADER_BYTES == 26_995`, hybrid `X25519+ML-KEM-768` / `Ed25519+ML-DSA-65`, unlock-time `FileStore` separation).
* **CI Release Artifact Freshness (`.github/workflows/release.yml`):** `jobs.release` now downloads the freshly built `cpp-v400-eval-report-ubuntu-latest` artifact immediately before publishing `SmartVault-v4.0.1.jar` and `cpp_v400_eval_report.md`, preventing stale checked-in reports from being attached to releases.

## Acknowledgments
SmartVault is inspired by the need for robust, user-friendly security tools that empower users to protect their digital assets against evolving threats. We acknowledge the contributions of the open-source community and the valuable feedback from our users that have helped shape the development of SmartVault.

---

## License
SmartVault is released under the MIT License. See `LICENSE` for details.
