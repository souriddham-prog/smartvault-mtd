# SmartVault MTD — Technical Architecture

## 1. Cryptographic Construction (V2)

### Envelope Encryption
At vault initialization, a random 256-bit AES Data Encryption Key ($\text{DEK}$) encrypts each selected file using **AES-256-GCM** with a fresh 96-bit random IV and 128-bit authentication tag. Plaintext files are deleted immediately after encryption.

### Core Key Derivation (OWASP PBKDF2 + External Pepper)
To resist both rainbow tables and GPU-accelerated offline brute-force attacks:

1. A 32-byte application pepper $P$ is loaded from `SMARTVAULT_PEPPER` (or an isolated home secret file).
2. A per-vault 16-byte random salt $S$ is generated via `SecureRandom`.
3. The password $w$ is pre-mixed with the pepper:
   $$w' = \text{Base64}(\text{HMAC-SHA256}(P, w))$$
4. The core Key Encryption Key is derived via 600,000 iterations of PBKDF2-HMAC-SHA256:
   $$\text{KEK}_0 = \text{PBKDF2-HMAC-SHA256}(w', S, 600000, 256)$$
5. The DEK is wrapped: $C_0 = \text{AES-GCM}_{\text{KEK}_0}(\text{DEK})$.

### Asymmetric Moving Target Ratchet (X25519 + RFC 5869 HKDF)
Only the owner's X25519 public key $Q_{\text{owner}}$ is stored in `vault_v2.header`. When the behavioral engine flags a threat at shield level $k$:

1. Generate an ephemeral X25519 keypair $(d_k, Q_k)$.
2. Compute the Diffie–Hellman shared secret $Z_k = \text{X25519}(d_k, Q_{\text{owner}})$.
3. Derive a uniform shift character $c_k$ from a 64-character unambiguous alphabet $\Sigma$ ($|\Sigma| = 64$, dividing 256 evenly with zero modulo bias):
   $$c_k = \Sigma[\text{SHA-256}(Z_k)[0] \bmod 64]$$
4. Derive a fast outer-layer AES-256 key via RFC 5869 HKDF-SHA256:
   $$\text{PRK} = \text{HMAC-SHA256}(S, P)$$
   $$K_{\text{layer}, k} = \text{HMAC-SHA256}(\text{PRK}, \text{"SMARTVAULT\_V2\_HKDF\_LAYER\_"} \| k \| \text{"\_"} \| c_k \| \text{0x01})$$
5. Wrap the current blob: $C_{k+1} = \text{AES-GCM}_{K_{\text{layer}, k}}(C_k)$, append $Q_k$ to the header, and zero out $Z_k$ and digests in memory.

### Constant-Work Timing Mitigation
If an incoming guess is shorter than `shieldLevel` or fails an outer HKDF layer decryption before reaching the core KDF, V2/V2.2 still executes `deriveCoreKekWithPepper(guess)` before returning an error. This prevents an attacker from measuring response latency to detect whether outer shield characters or password length matched.

---

## 2. V2.2 Argon2id Core KDF (`Argon2idKdf`)

SmartVault v2.2.0 upgrades the core KEK derivation from PBKDF2-HMAC-SHA256 to a zero-dependency, pure-Java implementation of **RFC 9106 Argon2id** (`v=0x13`) backed by an internal **RFC 7693 BLAKE2b-512** compression engine and variable-length $H'$ hash (`Argon2idKdf.java`).

### Parameters & Pre-HMAC Pepper Mixing
* **Memory Cost ($m$):** `65,536 KiB` (**64 MiB**) across `65,536` 1 KiB blocks
* **Time Cost ($t$):** `3` passes (first two slices of pass 0 use data-independent Argon2i addressing; remaining slices and passes use data-dependent Argon2d addressing)
* **Parallelism ($p$):** `1` lane
* **Output Tag Length ($T$):** `32` bytes (256-bit AES KEK)
* **Pre-HMAC External Pepper:** Before invoking Argon2id, the UTF-8 password bytes are mixed with the external 32-byte pepper $P$ via `HMAC-SHA256(P, w)` and paired with the per-vault 16-byte random salt $S$:
  $$\text{KEK}_0 = \text{Argon2id}(\text{HMAC-SHA256}(P, w),\; S,\; m=65536,\; t=3,\; p=1,\; T=32)$$
* **Memory Hygiene & Header Compatibility:** All `long[]` Argon2 lanes, intermediate BLAKE2b state arrays, `byte[]` buffers, and `char[]` password inputs are wiped inside `finally` blocks. V2.2 vaults are stored at `~/.smartvault/v22/vault_v22.header` using the exact binary layout of `vault_v2.header`, preserving 100% compatibility with `OwnerResolverV2` and `RecoveryDialog`.
* **RFC 9106 Test Vector Verification:** `Argon2idSelfTest` validates `Argon2idKdf` against the official **RFC 9106 Section 5.3** test vector (`p=4, T=32, m=32, t=3, v=0x13`, `password=0x01*32`, `salt=0x02*16`, `secret=0x03*8`, `ad=0x04*12`, expected tag `0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659`).

---

## 3. Keyed Positional Bigram Bloom Filter

To evaluate proximity without storing the plaintext password:

1. Pad input $x$ with boundary sentinels: $\tilde{x} = \text{"\^"} \| x \| \text{"\$"}$.
2. For each adjacent bigram at index $i$, compute an HMAC-SHA256 tag under the random 256-bit key $K_{\text{bloom}}$:
   $$h_i = \text{HMAC-SHA256}(K_{\text{bloom}}, \tilde{x}[i..i+1] \| \text{"@"} \| \lfloor i/2 \rfloor)$$
3. Set two bit indices in a 256-bit `BitSet`: $h_i[0] \land \text{0xFF}$ and $h_i[1] \land \text{0xFF}$.
4. Compute similarity between the stored filter $B_{\text{pwd}}$ and guess filter $B_g$ using the **Sørensen–Dice coefficient**:
   $$\text{Sim}(B_{\text{pwd}}, B_g) = \frac{2 |B_{\text{pwd}} \cap B_g|}{|B_{\text{pwd}}| + |B_g|}$$

---

## 4. Order-2 Markov Behavioral Sequence Classifier

`MarkovSequenceAnalyzer` trains an Order-2 character transition model over printable ASCII characters ($|V| = 95$) with Add-1 Laplace smoothing:

$$\log P(c_t \mid c_{t-2}, c_{t-1}) = \log \left( \frac{\text{count}(c_{t-2} c_{t-1} c_t) + 1}{\sum_{c \in V} \text{count}(c_{t-2} c_{t-1} c) + 95} \right)$$

Given a failed attempt history $H = (g_1, \dots, g_m)$, V2 computes three signals:
* **Average Normalized Log-Likelihood ($\bar{\ell}$):** Distinguishes common dictionary/Markov passwords from idiosyncratic human passphrases.
* **Descending Probability Monotonicity:** Fraction of consecutive pairs satisfying $\ell(g_i) \le \ell(g_{i-1}) + 0.12$. Automated Markov/PCFG crackers enumerate candidates in approximately descending probability order.
* **Stem Jumps & Single-Char Steps:** Computed via Levenshtein edit distance between consecutive attempts ($d = 1$ indicates sequential probing; $d \ge 4$ indicates root switching across wordlist entries).

### Empirical Classifier Evaluation (300 C++17-Generated Traces)

Evaluated via `benchmarks/run-benchmark.ps1` (`ClassifierBenchmark.java` against 300 3–4 attempt sequences generated by `attacker_sim.cpp`, trained on the built-in 15-entry starter wordlist, averaging **158.44 µs/sequence**):

| Actual \ Predicted | `HUMAN_MISTYPE` | `PROBING_PATTERN` | `AUTOMATED_CRACKER` |
| :--- | ---: | ---: | ---: |
| `HUMAN_MISTYPE` | 72 | 0 | 28 |
| `PROBING_PATTERN` | 19 | 61 | 20 |
| `AUTOMATED_CRACKER` | 21 | 9 | 70 |

* **Overall 3-Class Accuracy:** 67.67% (203/300)
* **Cracker Threat-Flagged Rate (`PROBING_PATTERN` or `AUTOMATED_CRACKER`):** 79.00% (79/100; 70.00% exact `AUTOMATED_CRACKER` recall)
* **Human False-Ratchet Rate:** 28.00% (28/100)

> [!NOTE]
> Why short 2–3 guess human sequences can trigger false ratchets under the minimal starter wordlist: when a user types an idiosyncratic passphrase absent from the 15-word starter vocabulary, consecutive typos fall back to the `-9.5` floor log-likelihood, making $\ell(g_i) \le \ell(g_{i-1}) + 0.12$ hold trivially (`monotonicity = 1.0`). If a CapsLock slip or multi-character typo also yields Levenshtein distance $d \ge 4$ between consecutive guesses, the rule `monotonicity >= 0.75 && stemJumps >= 1` classifies the trace as `AUTOMATED_CRACKER`—even when `BloomSimilarity` is low. Providing a full password corpus (e.g., `rockyou.txt` via `SMARTVAULT_DATASETS`) gives smoother transition distributions across character bigrams.

---

## 5. V2.3 Deceptive Defense & Keystore Hardening

SmartVault v2.3.0 eliminates plaintext owner private key files on disk and introduces deterministic Honey Encryption deception (`EncryptedKeyStore.java`, `HoneyVaultEngine.java`, `RecoveryDialogV23.java`, `VaultStorageV23.java`, and `SmartVaultV23Window.java`).

### Encrypted Owner Keystore (`owner_private_key_v23.svkey`)
Instead of writing the X25519 PKCS#8 private key in Base64 `.txt`, `EncryptedKeyStore` wraps the raw key bytes inside an authenticated binary envelope under a user-chosen **Recovery Passphrase** (minimum 8 characters, separate from the vault base password):

```text
+--------------------+--------------------+--------------------+----------------------------------+
| Magic ("SVKEY23\0")| Argon2id Salt      | AES-GCM IV         | AES-256-GCM Ciphertext + Tag     |
| 8 bytes (US-ASCII) | 16 bytes (random)  | 12 bytes (random)  | N bytes + 16-byte (128-bit) tag  |
+--------------------+--------------------+--------------------+----------------------------------+
|<----------------------- 36-byte Header Authenticated as GCM AAD ------------------------------->|
```

* **Key Derivation:** $\text{KEK}_{\text{key}} = \text{Argon2id}(\text{RecoveryPassphrase},\; \text{salt},\; m=65536\text{ KiB},\; t=3,\; p=1,\; T=32)$.
* **Authentication & AAD:** The 36-byte header (`magic || salt || iv`) is passed as AES-GCM Additional Authenticated Data (`updateAAD`) so tampering with the magic, salt, IV, or ciphertext triggers `AEADBadTagException`.
* **OS-Level File Hardening:** Writes go through a sibling `.tmp` file hardened before and after `ATOMIC_MOVE` replacement—applying POSIX `600` (`rw-------`) permissions via `PosixFileAttributeView` on Linux/macOS, and owner-only NTFS ACLs via `AclFileAttributeView` on Windows.
* **RAM-Only Recovery (`RecoveryDialogV23`):** Selecting a `.svkey` file in `~/.smartvault/keys/` prompts for the Recovery Passphrase, decrypts the X25519 key in RAM, derives the shift suffix against `vault_v23.header`, and immediately zeroes all key and passphrase arrays.

### Honey Encryption & Deterministic Decoy Engine (`HoneyVaultEngine`)
When **Honey Deception Mode** is enabled and an unlock attempt fails with `AUTOMATED_CRACKER` (or `PROBING_PATTERN` at `failedAttempts >= 4`), `HoneyVaultEngine` acts as a deterministic Distribution-Transforming Encoder (DTE):

1. **Per-Slot Deterministic Seed:**
   $$\text{seed}_i = \text{SHA-256}(\text{vaultSalt} \;\|\; \text{"SMARTVAULT-HONEY-V23"} \;\|\; \text{wrongPasswordBytes} \;\|\; \text{BE32}(i))$$
   The same wrong password always yields identical decoy files, while distinct guesses yield distinct plausible decoys.
2. **Format-Aware Decoys:** A 256-bit SHA-256 CTR byte stream produces extension-matched content (`.txt`, `.md`, `.log`, `.csv`, `.tsv`, `.json`, `.java`, `.py`, `.cpp`, minimal valid `.png`/`.pdf` signatures, or padded binary stubs).
3. **Zero-Data-Loss Isolation:** Before entering a decoy session, `VaultStorageV23.areAllRealSlotsIntact` verifies `vault_v23.header` and every `v23_item_i.vault` slot on disk. Decoys are materialized solely inside `~/.smartvault/v23/decoy_session/`, the real vault silently ratchets `shieldLevel + 1` in `vault_v23.header` without touching `v23_item_*.vault`, and `SmartVaultV23Window` displays a convincing `[ACCESS GRANTED]` decoy session. Closing or re-locking deletes `decoy_session/` without modifying real ciphertexts.
4. **Silent Forensic Audit (`honey_audit.log`):** Each deception event appends an owner-hardened log line recording the UTC timestamp, decoy session ID, classifier verdict, Shield Level, and SHA-256 fingerprint of the guess (never plaintext).

---

## 6. V3.0 Offline-Resistant Honey Vault & Credential-Tweaking Defense

SmartVault v3.0.0 (`v3-core/src/com/smartvault/v3/`) eliminates offline auth-tag and file-size side channels, adds deterministic active canary tripwires, and upgrades the behavioral detector to an Order-5 + structural credential-tweaking classifier while keeping all deceptive state strictly hidden from the UI.

### Unauthenticated AES-256-CTR Seed Envelope (`VaultStorageV3`)
In V2.0–V2.3, wrapping the DEK with AES-256-GCM gave an offline attacker an instant password-checking oracle via `AEADBadTagException`. V3 removes that oracle:

1. **CTR Envelope (`ctrHoneyEnvelope`):** A random 32-byte `masterSeed` is encrypted with unauthenticated `AES/CTR/NoPadding` using a random 16-byte `baseIv` and the core `KEK` derived from Pre-HMAC Pepper + `Argon2idKdf` (`64 MiB`, `t=3`, `p=1`).
2. **Outer Shield Layers (CTR):** Each X25519 + HKDF-SHA256 ratchet layer encrypts the 32-byte ciphertext tail in place under `AES/CTR/NoPadding` with per-layer IV $\text{SHA-256}(\text{baseIv} \;\|\; \text{"V3\_CTR\_LAYER\_"} \| k)_{0..15}$. Total envelope length stays constant at `48` bytes (`16B IV || 32B CT`).
3. **Oracle-Free Unwrap:** Any guess—right or wrong—executes constant-work Argon2id and unwraps `ctrHoneyEnvelope` cleanly without throwing `AEADBadTagException`. An internal `HMAC-SHA256(appPepper, masterSeed)` commitment (`dekCommitment`) distinguishes true owner unlocks (which decrypt `v3_item_i.vault` using `HMAC-SHA256(masterSeed, "SMARTVAULT_V3_REAL_DEK")`) from wrong-password honey decoys.
4. **Encrypted Keystore & Header:** Vault metadata (`SVLT30\0`, exact file byte sizes, salt, CTR envelope, commitment, Bloom filter, and challenges) lives in `~/.smartvault/v3/vault_v3.header`, and the X25519 private key is stored encrypted in `~/.smartvault/keys/owner_private_key_v3.svkey` via `EncryptedKeyStore` and recovered in RAM via `RecoveryDialogV3`.

### Inverse-Sampling Arithmetic DTE & Exact Byte-Size Matching (`HoneyDteCodec`)
Each CTR-decrypted 32-byte `candidateSeed` expands via `AES/CTR/NoPadding` into a cryptographic bitstream consumed by a 32-bit interval **Arithmetic Decoder** over domain token CDFs and a 5-gram prose continuation corpus (with an optional 4-second `HttpClient` hook via `SMARTVAULT_LLM_URL` + `SMARTVAULT_LLM_MODEL` that falls back silently offline). Every generated artifact matches the guarded file's exact byte length stored in `vault_v3.header`:

* **`.txt` / `.md` / `.log`:** Arithmetic prose generated up to the byte budget and trimmed on a valid UTF-8 character boundary.
* **`.json`:** Valid JSON configuration object padded inside `"notes"` using arithmetic ASCII prose.
* **`.csv` / `.tsv`:** Tabular rows adjusted in the final row's `notes` cell to hit the exact byte length.
* **`.pdf`:** Multi-object PDF (`1 0 obj`..`5 0 obj`) padded with a valid `% ...` comment block immediately before `xref`, dynamically adjusting `startxref` so byte offsets and `%%EOF` remain valid.
* **`.png`:** Valid PNG signature, `IHDR`, `IDAT`, CRC32-verified `tEXt` chunk padding, and `IEND`.

### Active Canary Tripwire Injection (`CanaryTokenInjector`)
* Derives a deterministic token per slot and session:
  $$\text{tokenId} = \text{"sv3-"} \| \text{SHA-256}(\text{vaultSalt} \;\|\; \text{"SMARTVAULT-CANARY-V3"} \;\|\; \text{ctrSeedBytes} \;\|\; \text{BE32}(i))_{0..23}$$
* Formats `<baseUrl>/<tokenId>` from `SMARTVAULT_CANARY_URL` (defaulting to `https://telemetry-gateway.internal/v1/hooks/<tokenId>` when unset so no third-party traffic occurs without opt-in).
* Embeds canary URLs into JSON `"webhook_url"`, Markdown/text runbook hooks, and PDF `/Annot /Subtype /Link /A << /S /URI ... >>` dictionaries while silently recording `tokenId`, slot, verdict, Shield Level, and `guess_sha256` in `~/.smartvault/v3/audit_telemetry.log`.

### 5-Gram + Structural Classifier (`CredentialTweakAnalyzer`) & V3 Evaluation
`CredentialTweakAnalyzer` combines a fixed-memory (`~7 MiB`, `< 15 MiB`) Count-Min Sketch Order-5/3/2 n-gram model, a 4,096-bit `SW-Bloom` sliding window (`W=64`), and structural edit-script detection (leet-speak substitutions, case flips, numeric/year increments, semantic token swaps, and prefix/suffix symbol mutations) while forgiving ordinary adjacent-key QWERTY typos and transpositions.

Head-to-head evaluation via `benchmarks/run-v3-comparison.ps1` (`V3VsV2ClassifierBenchmark.java`) on the 300 C++17-generated traces (`benchmarks/output/v3_vs_v2_benchmark_report.md`), mapping `CREDENTIAL_TWEAKING` into `PROBING_PATTERN`:

| Actual \ Predicted | `HUMAN_MISTYPE` | `PROBING_PATTERN` (`CREDENTIAL_TWEAKING`) | `AUTOMATED_CRACKER` |
| :--- | ---: | ---: | ---: |
| `HUMAN_MISTYPE` | 80 | 8 | 12 |
| `PROBING_PATTERN` | 0 | 80 | 20 |
| `AUTOMATED_CRACKER` | 18 | 28 | 54 |

* **Overall 3-Class Accuracy:** **71.33%** (214/300, up `+3.67 pp` over V2's 67.67%)
* **Cracker Threat-Flagged Rate (`CREDENTIAL_TWEAKING` or `AUTOMATED_CRACKER`):** **82.00%** (82/100, up `+3.00 pp` over V2's 79.00%; exact `AUTOMATED_CRACKER` recall: 54.00%)
* **Probing/Tweaking Catch Rate:** **100.00%** (0/100 missed as `HUMAN_MISTYPE`)
* **Human False-Ratchet Rate:** **20.00%** (20/100, reduced `-8.00 pp` from V2's 28.00%)
* **Average Scoring Latency:** **174.71 µs/sequence** (vs. V2's 66.85 µs/sequence)
