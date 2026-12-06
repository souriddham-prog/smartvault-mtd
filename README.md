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

* **Cross-Platform & Zero Dependencies:** Runs natively on Windows, macOS, and Linux on standard **JDK 17+ LTS** using `javax.crypto`, `java.security` (X25519), `java.net.http`, and Swing. Automatically applies `600` (`rw-------`) POSIX permissions on Linux/macOS and owner-only ACL permissions (`AclFileAttributeView`) on Windows.
* **Pepper-Bound AEAD Bloom Filter (`PepperedBloomFilter`, V3.3):** Removes plaintext `(K_BF, B)` from the header, derives `K_BF` and `K_enc` with HKDF from the reconstructed Shamir pepper, and stores a fixed 60-byte AES-256-GCM blob so identical single and dual workspace headers are exactly `16,874` bytes.
* **C++20 Adversarial & Memory Forensics Suite (V3.3):** The zero-dependency `benchmarks/cpp-attacker-sim/` suite confirms 99.9998% offline candidate reduction on v3.2 vs. 0% on v3.3, 0/1,000,000 Shamir single-share matches (~1.82M guesses/sec), and 0/1,000 RAM leaks with `VirtualLock`/`mlock` `SecureBuffer<32>`.
* **Shamir (2, 3) Threshold Pepper (`ShamirThresholdPepper`, V3.2):** GF(2^8) (`0x11B`) secret sharing splits the 32-byte pepper across local disk (`pepper_share_1.svp`), an external token file (Share 2 `.svp`), and a checksummed backup code (`SV32-S3-...`), verified against `SHA3-256(pepper)` before Argon2id runs.
* **Plausibly Deniable Dual-Seed Workspace (`DuressVaultStorageV32`, V3.2):** Fixed-size `16,928`-byte `vault_v32.header` stores two indistinguishable 96-byte AES-256-CTR envelopes and paired fixed manifests in randomized order; supports a full read/write Alternate Workspace under coercion while silently logging `verdict=COERCION_ACCESS` to `ForwardSecureAuditLog` and triggering `CanaryTokenInjector` when `SMARTVAULT_CANARY_URL` is configured.
* **Upgraded Encrypted Recovery (`RecoveryDialogV32`, V3.2):** Opens directly in `~/.smartvault/keys/` with hidden files enabled (`setFileHidingEnabled(false)`) and `*.svkey` filters so `.smartvault` directories and encrypted owner keys are visible by default.
* **Key-Committing Slot AEAD (`KeyCommittingAead`, V3.1–V3.2):** Hardens slot encryption against multi-key AES-GCM collisions (AWS-2025-032) using domain-separated HKDF-style HMAC-SHA256 subkeys, constant-time verified SHA3-256 key commitment tags (`C_key`) inside `"SV31SLOT"` envelopes, and per-batch SHA3-256 commitments.
* **Honey-Encrypted Metadata Manifest (`VaultStorageV31` / `DuressVaultStorageV32`):** Stores zero plaintext filenames or paths inside vault headers; paths, sizes, and batch commitments are sealed inside a fixed-size (`>= 8192 B`) AES-CTR block while wrong passwords synthesize plausible decoy filenames.
* **Forward-Secure Hash-Chained Audit Log (`ForwardSecureAuditLog`, V3.1–V3.2):** Protects forensic telemetry with a Bellare–Yee ratcheting `HmacSHA256` + SHA-256 hash chain (`audit_chain.log` / `.audit_chain.key`) and a hidden owner integrity verifier (`Ctrl+Shift+V`).
* **Offline-Resistant Honey Encryption (V3.0–V3.1):** Replaces GCM key wrapping with an unauthenticated **AES-256-CTR** seed envelope (zero `AEADBadTagException` offline oracle) feeding a pure-Java **5-gram inverse-sampling Arithmetic DTE** (`HoneyDteCodec`, with optional local LLM hook via `SMARTVAULT_LLM_URL`) and **exact byte-size matching** across `.txt`, `.json`, `.csv`, `.pdf`, and `.png`.
* **Active Canary Tripwires (V3.0):** Deterministically derives per-session canary tokens (`CanaryTokenInjector`) embedded into `.json`, `.md`/`.txt`, and PDF `/Annot /Link /URI` artifacts (`SMARTVAULT_CANARY_URL` opt-in) with silent hashed telemetry in `audit_telemetry.log`.
* **Encrypted Owner Keystore (`.svkey`) & Recovery (`RecoveryDialogV3` / `RecoveryDialogV23`):** Owner X25519 private keys are encrypted at rest via AES-256-GCM + Argon2id (`64 MiB`, `t=3`) under a separate Recovery Passphrase and decrypted strictly in RAM inside `~/.smartvault/keys/`.
* **5-Gram + Structural Credential-Tweaking Detector (`CredentialTweakAnalyzer`, V3.0):** Pairs a `< 10 MiB` Count-Min Sketch Order-5/3/2 model and Sliding-Window Bloom Filter (`SW-Bloom`) with structural edit-script detection (leet-speak, case flips, year increments, semantic swaps, symbol mutations) while forgiving ordinary QWERTY typos.
* **Stealth UI & Crash-Safe Atomic Storage:** Zero visible Honey/Decoy/Canary UI indicators, atomic `.tmp` + `ATOMIC_MOVE` writes, Auto Re-Lock on window close, and read-only deceptive sessions that never overwrite real `.vault` slots.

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

## Evolution: V1 Prototype through V3.3.2 Release

| Dimension | V1 (`v1-prototype`) | V2 (`v2.0.0`) | V2.1 (`v2.1.0`) | V2.2 (`v2.2.0`) | V2.3 (`v2.3.0`) | V3.0 (`v3.0.0`) | V3.1 (`v3.1.0`) | V3.2 (`v3.2.0`) | V3.3 (`v3.3.0`) | V3.3.1 (`v3.3.1`) | V3.3.2 (`v3.3.2` Final Hardening Release, 2026-12-05) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Distribution & CI** | Manual `javac` | Manual `javac` | `SmartVault-v2.1.0.jar` + CI | `SmartVault-v2.2.0.jar` + C++17 benchmarks | `SmartVault-v2.3.0.jar` + `V23SecuritySelfTest` | `SmartVault-v3.0.0.jar` + `V30SecuritySelfTest` | `SmartVault-v3.1.0.jar` + `V31SecuritySelfTest` | `SmartVault-v3.2.0.jar` + `V32SecuritySelfTest` | `SmartVault-v3.3.0.jar` + `V33SecuritySelfTest` | `SmartVault-v3.3.1.jar` + `V331SecuritySelfTest` | `SmartVault-v3.3.2.jar` + `V332SecuritySelfTest` + final C++20 evaluation |
| **Protected Scope** | Single file | Multi-file | Live manager | `~/.smartvault/v22/vault_v22.header` | `~/.smartvault/v23/vault_v23.header` | `~/.smartvault/v3/vault_v3.header` | Zero-plaintext metadata | Fixed dual-workspace V3.2 | Pepper-bound 60-byte Bloom AEAD | `~/.smartvault/v331/` hardened workspace | **`~/.smartvault/v332/`:** fixed 17,505-byte padded headers, `gen + 1` re-sealing, pre-check MAC attempts, and decoupled visible shield transitions |
| **External Share 2** | None | None | None | None | None | None | None | Optional location | Shamir pepper | Enforced external Share 2 | **`FileStore`-verified external Share 2**, written directly in memory with `StandardOpenOption.CREATE_NEW` |
| **Slot Integrity & Plaintext Safety** | Direct writes | Direct writes | Atomic `.tmp` | Atomic `.tmp` | Atomic `.tmp` + ACL | OS ACL | OS ACL | OS ACL | Locked-RAM scrubber | Pepper-bound manifest MAC + path AAD | **Full AEAD slot decryption verification before plaintext deletion**, with no post-delete rollback |
| **Audit & State** | None | None | None | None | Honey audit | Canary + chain | Forward-secure chain | Coercion audit | V3.3 Bloom hardening | `ForwardSecureAuditLogV331` | **Owner-pinned `ForwardSecureAuditLogV332`** keyed by `SHA-256(sealed_k0)`, single-record atomic append journal, and zero password-derived hashes in coercion entries |
| **Shield & Attempt State** | Basic lockout | PBKDF2 | Atomic attempt | Argon2id | Persistent pepper state | CTR + attempt state | Persistent audit state | Persistent dual state | Pepper-bound Bloom | MAC-authenticated attempt accounting | Pre-check MAC-authenticated attempts with generation-based re-sealing and decoupled visible shield transitions |
| **C++20 Evaluation** | None | None | None | None | None | None | None | C++17/C++20 suite | C++20 suite | C++20 suite | **500,000 / 500,000 distinct**, 82,389 guesses/sec; $I(PW;B,K)=18.9316$ bits; unbiased one-sided DP sweep; 0/1,000,000 Share-2 matches; real 17,505-byte Java header CTR sanity; 0/1,000 scoped scrubber matches |

---

## Quick Start (Windows, macOS & Linux)

### Prerequisites
* **JDK 17 or newer** (`java -version` / `javac -version`). No Maven, Gradle, or external JARs required.
* *(Optional)* Place a password wordlist (e.g., `rockyou.txt` renamed to `passwords.txt`) in `~/.smartvault/datasets/` (or set `SMARTVAULT_DATASETS`). If absent, SmartVault generates a starter wordlist automatically.

### Option 1: Download & Run the Executable JAR (`SmartVault-v3.3.2.jar`)

1. Download `SmartVault-v3.3.2.jar` from the [Latest GitHub Release](https://github.com/souriddham-prog/smartvault-mtd/releases/latest).
2. Launch the V3.3.2 final hardening release. It uses the dedicated `~/.smartvault/v332/` directory:

```bash
java -jar SmartVault-v3.3.2.jar
```

### Option 2: Build the JAR from Source

**macOS / Linux:**
```bash
chmod +x scripts/build-jar-v332.sh
./scripts/build-jar-v332.sh

# Launch the packaged V3.3.2 Vault GUI
java -jar dist/SmartVault-v3.3.2.jar

# Optional: Run the RFC 9106 Argon2id and V2.3–V3.3.2 Security self-tests
java -cp out com.smartvault.v2.Argon2idSelfTest
java -cp out com.smartvault.v2.V23SecuritySelfTest
java -cp out com.smartvault.v3.V30SecuritySelfTest
java -cp out com.smartvault.v3.V31SecuritySelfTest
java -cp out com.smartvault.v3.V32SecuritySelfTest
java -cp out com.smartvault.v3.V33SecuritySelfTest
java -cp out com.smartvault.v3.V331SecuritySelfTest
java -cp out com.smartvault.v3.V332SecuritySelfTest
```

**Windows (PowerShell):**
```powershell
.\scripts\build-jar-v332.ps1

# Launch the packaged V3.3.2 Vault GUI
java -jar dist\SmartVault-v3.3.2.jar

# Optional: Run the RFC 9106 Argon2id and V2.3–V3.3.2 Security self-tests
java -cp out com.smartvault.v2.Argon2idSelfTest
java -cp out com.smartvault.v2.V23SecuritySelfTest
java -cp out com.smartvault.v3.V30SecuritySelfTest
java -cp out com.smartvault.v3.V31SecuritySelfTest
java -cp out com.smartvault.v3.V32SecuritySelfTest
java -cp out com.smartvault.v3.V33SecuritySelfTest
java -cp out com.smartvault.v3.V331SecuritySelfTest
java -cp out com.smartvault.v3.V332SecuritySelfTest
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
| `SMARTVAULT_PEPPER` | `~/.smartvault_v31.pepper` (V3.1) / `~/.smartvault_v3.pepper` (V3.0) | External application pepper for V2.3–V3.1 (V3.2 uses Shamir (2, 3)$ `.svp` / `SV32-S3-...` shares instead) |
| `SMARTVAULT_CANARY_URL` | `https://telemetry-gateway.internal/v1/hooks` | Optional owner-configured base URL for V3.0–V3.2 canary tripwires & silent coercion webhooks |
| `SMARTVAULT_LLM_URL` | *(Unset / Offline)* | Optional local OpenAI-compatible endpoint (e.g., Ollama/Jan) for DTE prose |
| `SMARTVAULT_LLM_MODEL` | *(Unset / Offline)* | Model name used when `SMARTVAULT_LLM_URL` is configured |

### Demo Walkthrough
1. **Initialize:** Launch `SmartVaultV2Window`, choose one or more files, and set a base password. Plaintext files are encrypted into `~/.smartvault/v2/` and removed from disk.
2. **Simulate an Attack:** Enter probability-ordered or sequential guesses (e.g., `falcon123`, `falcon12`, `falcon1`). Observe the behavioral classifier trigger `AUTOMATED_CRACKER` or `PROBING_PATTERN` and ratchet the vault to **Shield Level 1+**.
3. **Recover as Owner:** Run `OwnerResolverV2` to compute the required shift suffix from the ephemeral public challenges in `vault_v2.header`, then unlock using `<BasePassword><ShiftSuffix>`.
4. **Edit & Re-Lock:** Edit the restored plaintext files and click **Re-Lock V2** to re-encrypt and remove plaintext copies.

---

## Benchmarks & Empirical Evaluation

SmartVault includes a standalone **C++17 Attacker & Memory-Hardness Simulator** (`benchmarks/cpp-attacker-sim/attacker_sim.cpp`) and JVM classifier evaluators (`ClassifierBenchmark.java` and `V3VsV2ClassifierBenchmark.java`):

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

* **Defense Against GPU/CUDA Offline Cracking:** Attackers routinely use GPU-accelerated tools (e.g., Hashcat on CUDA) to brute-force leaked password hashes. SmartVault V2 counters this with a 600,000-iteration PBKDF2 core KDF, an externally isolated pepper, and online Moving Target ratcheting—while keeping the defender's Markov analyzer lightweight enough to run in microseconds on any CPU without NVIDIA GPU dependencies.
* **Air-Gapped Key Hygiene:** For local testing convenience, initialization saves `owner_private_key_v2.txt` under `~/.smartvault/keys/`. In any real deployment, move that file off the host machine immediately (e.g., to an offline phone or hardware storage).
* **Per-Layer Entropy:** Each shield layer adds 1 character from a 64-character alphabet (6 bits per layer). Its role is to invalidate an attacker's active guessing trajectory before the 5-attempt lockout shreds the DEK, not to replace strong base password entropy.
* **Host-Level Rollback:** Because state lives on the local filesystem, a privileged attacker who snapshots `vault_v2.header` before guessing can roll back the attempt counter. Hardware-backed monotonic counters (TPM) are required to close disk-rollback attacks.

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

## Acknowledgments
SmartVault is inspired by the need for robust, user-friendly security tools that empower users to protect their digital assets against evolving threats. We acknowledge the contributions of the open-source community and the valuable feedback from our users that have helped shape the development of SmartVault.

---

## License
SmartVault is released under the MIT License. See `LICENSE` for details.
