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

* **Cross-Platform & Zero Dependencies:** Runs natively on Windows, macOS, and Linux on standard **JDK 17+ LTS** using `javax.crypto`, `java.security` (X25519), and Swing. Automatically applies `600` (`rw-------`) POSIX permissions to key and pepper files on Linux and macOS.
* **Envelope + Onion Encryption:** Files are encrypted once with a random 256-bit AES-GCM Data Encryption Key (DEK). The DEK is wrapped by a hardened Key Encryption Key (KEK) and dynamically re-wrapped with outer shield layers without re-encrypting the underlying files.
* **Zero-Plaintext Proximity Detection:** The base password is never stored. At initialization, a keyed 256-bit HMAC-SHA256 positional bigram Bloom filter is built to compute Sørensen–Dice similarity against incoming guesses.
* **Asymmetric Offline Key Ratcheting (X25519):** Only the owner's X25519 public key resides on the host machine. When triggered, the vault generates an ephemeral X25519 keypair, derives a bias-free 6-bit shift character (64-char alphabet) via ECDH + SHA-256, wraps the DEK in a new RFC 5869 HKDF-SHA256 layer, and wipes the ephemeral secret from RAM.
* **Built-In GUI & Offline Recovery (`RecoveryDialog` / `OwnerResolverV2`):** Using the air-gapped X25519 private key and the vault header's public ephemeral challenges, the legitimate owner reconstructs the exact shift suffix needed to peel all active shield layers—either directly inside the v2.1.0 GUI or via the standalone CLI resolver.
* **Behavioral Sequence Classification (V2+):** Combines Laplace-smoothed Order-2 Markov log-likelihoods, descending probability monotonicity, and Levenshtein edit distance to distinguish benign human typos from probability-ordered automated crackers (Markov/PCFG generators).
* **Crash-Safe Atomic Storage & Auto Re-Lock (V2.1):** Encrypted `.vault` slots and `vault_v2.header` are written via `.tmp` staging and atomic moves, and closing the window while unlocked automatically re-encrypts files and wipes the DEK from memory.
* **Cryptographic Hard Lockout:** After 5 failed attempts, the wrapped DEK is zeroed out in both RAM and disk storage.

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

## Evolution: V1 Prototype vs. V2 Core vs. V2.1 vs. V2.2 Release

| Dimension | V1 (`v1-prototype`) | V2 (`v2.0.0`) | V2.1 (`v2.1.0`) | V2.2 (`v2.2.0` Latest) |
| :--- | :--- | :--- | :--- | :--- |
| **Distribution & CI** | Manual `javac` compilation | Manual `javac` compilation | Executable JAR (`SmartVault-v2.1.0.jar`) + cross-platform GitHub Actions CI & auto-release | Executable JAR (`SmartVault-v2.2.0.jar`) + cross-platform CI, RFC 9106 self-test & C++17 benchmarks (`benchmarks/`) |
| **Protected Scope** | Single file (`secret.vault`) | Multi-file vault (`v2_item_i.vault` slots fixed at init) | Live multi-file vault manager (`JList` status, **Add Files** / **Remove Selected** with slot compaction) | Live multi-file vault manager (`~/.smartvault/v22/vault_v22.header`, Add/Remove, slot compaction) |
| **Crash Safety & Lifecycle** | Direct file writes; manual re-lock | Direct file writes; manual re-lock | **Atomic `.tmp` + `ATOMIC_MOVE` writes**, **Auto Re-Lock** on window close, and **One-Click Hard-Lockout Reset** | **Atomic `.tmp` + `ATOMIC_MOVE` writes**, **Auto Re-Lock** on window close, and **One-Click Hard-Lockout Reset** |
| **Password Management** | Fixed at initialization | Fixed at initialization | **Change Base Password** in unlocked mode (re-wraps DEK, recomputes Bloom filter, resets shield) | **Change Base Password** in unlocked mode (re-wraps DEK with Argon2id, recomputes Bloom filter, resets shield) |
| **Owner Recovery** | Single-file CLI (`OwnerResolver`) | Multi-file CLI (`OwnerResolverV2`) | Built-in GUI **`RecoveryDialog`** (paste key or load file, Copy Suffix) + full `OwnerResolverV2` CLI compatibility | Built-in GUI **`RecoveryDialog`** + 100% binary-compatible `OwnerResolverV2 <vault_v22.header>` support |
| **Core KDF** | PBKDF2-HMAC-SHA256 (65,536 iterations) | OWASP PBKDF2-HMAC-SHA256 (**600,000 iterations**) | OWASP PBKDF2-HMAC-SHA256 (**600,000 iterations**) with `char[]` / key memory wiping | Pure-Java **RFC 9106 Argon2id** (**64 MiB, t=3**, internal BLAKE2b-512) verified against official test vectors |
| **Salt & Pepper** | Static salt | Per-vault random 16-byte salt + external **Pepper** (pre-HMAC) | Per-vault random 16-byte salt + external **Pepper** (pre-HMAC) | Per-vault random 16-byte salt + external **Pepper** (pre-HMAC into Argon2id) |
| **Timing Side-Channel** | Fast-fail on short guesses / layer mismatch | Constant-work KDF execution even on short or early-failing guesses | Constant-work KDF execution even on short or early-failing guesses | Constant-work Argon2id execution even on short or early-failing guesses |
| **Outer Shield KDF** | Slow PBKDF2 per layer | Fast RFC 5869 **HKDF-SHA256** (Extract-then-Expand, <1 ms/layer) | Fast RFC 5869 **HKDF-SHA256** (Extract-then-Expand, <1 ms/layer) | Fast RFC 5869 **HKDF-SHA256** (Extract-then-Expand, <1 ms/layer) |
| **Attacker Modeling** | Next-guess trajectory & Markov rollouts | Sequence classifier (`HUMAN_MISTYPE` vs. `PROBING_PATTERN` vs. `AUTOMATED_CRACKER`) | Sequence classifier (`HUMAN_MISTYPE` vs. `PROBING_PATTERN` vs. `AUTOMATED_CRACKER`) | Sequence classifier + standalone **C++17 attacker & memory-hardness benchmark suite** (`benchmarks/`) |
| **False-Positive Handling** | Fixed 65% direct / 70% predicted thresholds | Dynamic matrix forgiving benign human mistypes up to 72% similarity | Dynamic matrix forgiving benign human mistypes up to 72% similarity | Dynamic matrix forgiving benign human mistypes up to 72% similarity |

---

## Quick Start (Windows, macOS & Linux)

### Prerequisites
* **JDK 17 or newer** (`java -version` / `javac -version`). No Maven, Gradle, or external JARs required.
* *(Optional)* Place a password wordlist (e.g., `rockyou.txt` renamed to `passwords.txt`) in `~/.smartvault/datasets/` (or set `SMARTVAULT_DATASETS`). If absent, SmartVault generates a starter wordlist automatically and caches the compiled Markov model.

### Option 1: Download & Run the Executable JAR (`SmartVault-v2.2.0.jar`)

1. Download `SmartVault-v2.2.0.jar` from the [Latest GitHub Release](https://github.com/souriddham-prog/smartvault-mtd/releases/latest).
2. *(Optional)* Supply an external pepper via `SMARTVAULT_PEPPER`, then launch the desktop app:

```bash
java -jar SmartVault-v2.2.0.jar
```

### Option 2: Build the JAR from Source

**macOS / Linux:**
```bash
chmod +x scripts/build-jar-v22.sh
./scripts/build-jar-v22.sh

# Optional: supply an external pepper via environment variable
export SMARTVAULT_PEPPER="replace-with-high-entropy-secret"

# Launch the packaged V2.2.0 Vault GUI
java -jar dist/SmartVault-v2.2.0.jar

# Optional: Run the RFC 9106 Argon2id self-test
java -cp out com.smartvault.v2.Argon2idSelfTest

# Optional: Run the standalone V2 Offline Owner Resolver CLI whenever Shield Level > 0
java -cp out com.smartvault.v2.OwnerResolverV2 ~/.smartvault/v22/vault_v22.header
```

**Windows (PowerShell):**
```powershell
.\scripts\build-jar-v22.ps1

# Optional: supply an external pepper via environment variable
$env:SMARTVAULT_PEPPER = "replace-with-high-entropy-secret"

# Launch the packaged V2.2.0 Vault GUI
java -jar dist\SmartVault-v2.2.0.jar

# Optional: Run the RFC 9106 Argon2id self-test
java -cp out com.smartvault.v2.Argon2idSelfTest

# Optional: Run the standalone V2 Offline Owner Resolver CLI whenever Shield Level > 0
java -cp out com.smartvault.v2.OwnerResolverV2 "$env:USERPROFILE\.smartvault\v22\vault_v22.header"
```

### Compile & Run V1 (Historical Prototype)

```bash
javac -d out v1-prototype/src/com/smartvault/v1/*.java
java -cp out com.smartvault.v1.SmartVaultWindow
java -cp out com.smartvault.v1.OwnerResolver
```

### Configuration via Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SMARTVAULT_HOME` | `~/.smartvault` | Root directory for vault headers, encrypted slots, and key backups |
| `SMARTVAULT_DATASETS` | `$SMARTVAULT_HOME/datasets` | Directory containing `passwords.txt` and compiled `.bin` caches |
| `SMARTVAULT_PEPPER` | `~/.smartvault_v2.pepper` | External application pepper mixed before PBKDF2-600k in V2 |

### Demo Walkthrough
1. **Initialize:** Launch `SmartVaultV2Window`, choose one or more files, and set a base password. Plaintext files are encrypted into `~/.smartvault/v2/` and removed from disk.
2. **Simulate an Attack:** Enter probability-ordered or sequential guesses (e.g., `falcon123`, `falcon12`, `falcon1`). Observe the behavioral classifier trigger `AUTOMATED_CRACKER` or `PROBING_PATTERN` and ratchet the vault to **Shield Level 1+**.
3. **Recover as Owner:** Run `OwnerResolverV2` to compute the required shift suffix from the ephemeral public challenges in `vault_v2.header`, then unlock using `<BasePassword><ShiftSuffix>`.
4. **Edit & Re-Lock:** Edit the restored plaintext files and click **Re-Lock V2** to re-encrypt and remove plaintext copies.

---

## Benchmarks & Empirical Evaluation

SmartVault v2.2.0 includes a standalone **C++17 Attacker & Memory-Hardness Simulator** (`benchmarks/cpp-attacker-sim/attacker_sim.cpp`) and JVM classifier evaluator (`benchmarks/java-eval/ClassifierBenchmark.java`):

* **Memory-Hardness (4-thread C++17):** Compute-only SHA-256 (1,000 rounds/guess, `< 0.1 MiB` RAM) runs at **5,333.33 guesses/sec** vs. **19.12 guesses/sec** for Argon2-style 64 MiB/thread (**256.0 MiB** peak RAM) — a **278.9x slowdown**.
* **Behavioral Classifier (300 traces, JVM):** **158.44 µs/sequence** average latency, **67.67%** overall 3-class accuracy, **79.00%** cracker threat-flagged rate (**70.00%** exact `AUTOMATED_CRACKER` recall), and **28.00%** human false-ratchet rate on short sequences.

See [`docs/architecture.md`](docs/architecture.md) for the full 3x3 confusion matrix and analysis. To reproduce locally (requires JDK 17+ and `g++` or `clang++` with C++17 support):

**macOS / Linux:**
```bash
chmod +x benchmarks/run-benchmark.sh
./benchmarks/run-benchmark.sh
```

**Windows (PowerShell):**
```powershell
.\benchmarks\run-benchmark.ps1
```

---

## Threat Model & Design Notes

* **Defense Against GPU/CUDA Offline Cracking:** Attackers routinely use GPU-accelerated tools (e.g., Hashcat on CUDA) to brute-force leaked password hashes. SmartVault V2 counters this with a 600,000-iteration PBKDF2 core KDF, an externally isolated pepper, and online Moving Target ratcheting—while keeping the defender's Markov analyzer lightweight enough to run in microseconds on any CPU without NVIDIA GPU dependencies.
* **Air-Gapped Key Hygiene:** For local testing convenience, initialization saves `owner_private_key_v2.txt` under `~/.smartvault/keys/`. In any real deployment, move that file off the host machine immediately (e.g., to an offline phone or hardware storage).
* **Per-Layer Entropy:** Each shield layer adds 1 character from a 64-character alphabet (6 bits per layer). Its role is to invalidate an attacker's active guessing trajectory before the 5-attempt lockout shreds the DEK, not to replace strong base password entropy.
* **Host-Level Rollback:** Because state lives on the local filesystem, a privileged attacker who snapshots `vault_v2.header` before guessing can roll back the attempt counter. Hardware-backed monotonic counters (TPM) are required to close disk-rollback attacks.
