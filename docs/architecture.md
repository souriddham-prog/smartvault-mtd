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

---

## 7. V3.1 Disk Hygiene & Tamper-Evident Forensics

SmartVault v3.1.0 (`KeyCommittingAead.java`, `VaultStorageV31.java`, `ForwardSecureAuditLog.java`, `SmartVaultV31Window.java`) closes multi-key AES-GCM collision attacks, eliminates plaintext filename leakage from vault headers, and adds forward-secure, tamper-evident forensic audit logging.

### Key-Committing Slot AEAD (`"SV31SLOT"`, `KeyCommittingAead`)
Standard AES-GCM is non-key-committing: two distinct keys $K_1 \neq K_2$ can produce valid decryption tags for the same ciphertext (e.g., AWS-2025-032). V3.1 replaces raw GCM slots (`~/.smartvault/v31/v31_item_i.vault`) with a CMT-4 style key-committing envelope:

1. **Per-Slot Key Derivation:** From the 32-byte `masterSeed`, `VaultStorageV31.deriveSlotKey` derives a unique per-slot key:
   $$\text{slotKey}_i = \text{HMAC-SHA256}(\text{masterSeed},\; \text{"SV31-SLOT-KEY"} \;\|\; \text{BE32}(i))$$
2. **Domain-Separated Encryption & Commitment Subkeys:** For a fresh 96-bit random nonce $N$, `KeyCommittingAead` derives independent HKDF-style HMAC-SHA256 subkeys:
   $$K_{\text{enc}} = \text{HMAC-SHA256}(\text{slotKey}_i,\; \text{"SV31-ENC"} \;\|\; N \;\|\; \text{BE32}(i))$$
   $$K_{\text{cmt}} = \text{HMAC-SHA256}(\text{slotKey}_i,\; \text{"SV31-CMT"} \;\|\; N \;\|\; \text{BE32}(i))$$
3. **SHA3-256 Commitment Binding Slot & Filename:** Computing $h_{\text{file}} = \text{SHA-256}(\text{filename}_{\text{UTF-8}})$:
   $$C_{\text{key}} = \text{SHA3-256}(K_{\text{cmt}} \;\|\; N \;\|\; \text{BE32}(i) \;\|\; h_{\text{file}})$$
4. **Binary Slot Envelope (`68` bytes total overhead):**
   ```text
   +--------------------+----------------+----------------------+----------------------------------+
   | Magic ("SV31SLOT") | Nonce N        | Key Commitment C_key | AES-256-GCM Ciphertext + Tag     |
   | 8 bytes (US-ASCII) | 12 bytes       | 32 bytes (SHA3-256)  | P bytes + 16-byte (128-bit) tag  |
   +--------------------+----------------+----------------------+----------------------------------+
   |<----------------------- HEADER_BYTES = 52 ------------------------>|
   ```
   AES-256-GCM is initialized with $K_{\text{enc}}$, $N$, and `AAD = C_key || BE32(i) || h_file`.
5. **Constant-Time Verification & Batch Commitment:** `decryptSlot` recomputes `expectedCKey` and checks `MessageDigest.isEqual(storedCKey, expectedCKey)` *before* invoking `Cipher` decryption, rejecting wrong keys, swapped slot indices, filename mismatches, or modified `C_key` tags. Across all $n$ slots, `computeBatchCommitment` computes $\text{SHA3-256}(\text{BE32}(n) \| \text{BE32}(|C_0|) \| C_0 \| \dots)$ stored inside the encrypted manifest and checked via `verifyBatchCommitments`.

### Padded AES-CTR Honey-Encrypted Metadata Manifest (`VaultStorageV31`)
Previous headers stored guarded file paths and byte sizes in the clear. In V3.1 (`~/.smartvault/v31/vault_v31.header`, magic `"SVLT31\0"`):

1. **Zero Plaintext Paths in Header:** `vault_v31.header` contains only scalar counters (`slotCount`, `shieldLevel`, `failedAttempts`, `hardLocked`), `vaultSalt`, `auditGenesisHash`, `ctrHoneyEnvelope`, `encryptedManifest`, `dekCommitment`, `ownerPublicKeyBytes`, `bloomHmacKey`, `passwordBloomFilter`, and `challengePubKeys`.
2. **Fixed-Size Padded CTR Manifest:** The manifest payload (`"SV31MAN\0"` || `slotCount` || `[UTF8 path, int64 plainBytes]...` || `batchCommitment`) is padded with CSPRNG random bytes to a minimum block size of `MANIFEST_BLOCK_BYTES = 8192` bytes (expanding in `4096`-byte steps if needed) and encrypted using unauthenticated `AES/CTR/NoPadding` under a random 16-byte `manifestIv` (`16B IV || CT`) and derived manifest key:
   $$K_{\text{man}} = \text{HMAC-SHA256}(\text{KEK}_0,\; \text{"SV31-MANIFEST-CTR"})$$
3. **Joint X25519 CTR Shield Ratcheting:** `ratchetCtrShieldLayer` wraps *both* `ctrHoneyEnvelope` and `encryptedManifest` with fresh ephemeral X25519 + HKDF-SHA256 AES-CTR layers (`deriveLayerCtrIv` using `"V31_CTR_LAYER_" || layerIndex`).
4. **Oracle-Free Wrong-Password Synthesis:** Wrong passwords execute constant-work Argon2id and unwrap pseudorandom `candidateSeed` / `candidateManifestBytes` without raising `AEADBadTagException`. Exact plaintext sizes are recovered strictly from on-disk slot sizes (`KeyCommittingAead.plaintextSizeFromSlotSize(encryptedSlotBytes) = encryptedSlotBytes - 68`), paired with deterministic synthetic filenames (`synthesizePlausibleFilenames`) and `CanaryTokenInjector` URLs inside `~/.smartvault/v31/session_files/` without disturbing real `v31_item_*.vault` files. Owner keys remain protected in `~/.smartvault/keys/owner_private_key_v31.svkey` via `EncryptedKeyStore` and unlock via `RecoveryDialogV3`.

### Forward-Secure Ratcheting HMAC Audit Chain (`ForwardSecureAuditLog`)
To ensure local telemetry cannot be silently rewritten or trimmed after an intrusion, V3.1 logs every deceptive event to `~/.smartvault/v31/audit_chain.log` using a Bellare–Yee ratcheting chain key stored atomically with owner-only OS permissions in `~/.smartvault/v31/.audit_chain.key`:

1. **Header-Anchored Genesis:** At vault initialization, `vault_v31.header` commits to:
   $$H_0 = \text{SHA-256}(\text{"SMARTVAULT-V31-AUDIT-GENESIS"} \;\|\; \text{vaultSalt})$$
2. **Hash Chain & Per-Entry Ratcheting MAC:** For each sequence index $i \ge 0$ (`prev_0 = H_0`, `prev_i = hash_{i-1}`):
   $$\text{hash}_i = \text{SHA-256}(\text{prev}_i \;\|\; \text{payload}_i)$$
   $$\text{mac}_i = \text{HMAC-SHA256}(\text{chainKey}_i,\; \text{hash}_i)$$
   written as one append-only line:
   ```text
   seq=<i> | prev=<hex> | hash=<hex> | mac=<hex> | <UTC_timestamp> | <tokenId> | <slotIndex> | <verdict> | <shieldLevel> | <SHA256(guess)> | <canaryUri>
   ```
3. **Irreversible Key Ratchet:** Immediately after each append succeeds, `.audit_chain.key` is atomically overwritten with:
   $$\text{chainKey}_{i+1} = \text{SHA-256}(\text{"SV31-RATCHET"} \;\|\; \text{chainKey}_i)$$
   and prior key bytes are wiped in memory, preventing post-compromise forgery of historical MACs.
4. **Hidden Integrity Verifier (`Ctrl+Shift+V`):** Inside `SmartVaultV31Window`, pressing `Ctrl+Shift+V` runs `ForwardSecureAuditLog.verifyChain(auditLogFile, header.auditGenesisHash)`, checking sequence continuity (`seq = 0..n-1`), genesis linkage, `prev` pointers, and SHA-256 entry hashes to report `INTACT` or `TAMPERED` (catching single-character edits or mid-chain line deletions) with zero visible deceptive terminology in regular UI labels or logs.

---

## 8. V3.2 Physical & Coercion Defense

SmartVault v3.2.0 (`ShamirThresholdPepper.java`, `DuressVaultStorageV32.java`, `RecoveryDialogV32.java`, `SmartVaultV32Window.java`) eliminates single-disk pepper theft exposure and defends against physical coercion using $(2, 3)$ threshold cryptography and a fixed-size, plausibly deniable dual workspace.

### $\mathrm{GF}(2^8)$ Shamir $(2, 3)$ Threshold Pepper (`ShamirThresholdPepper`)
In V2.3–V3.1, an attacker who images the user's home directory obtains both the vault header and the local `.pepper` file. V3.2 splits a CSPRNG 32-byte pepper $P$ using Shamir $(k=2, n=3)$ secret sharing in $\mathrm{GF}(2^8)$ modulo the AES irreducible polynomial `0x11B` ($x^8 + x^4 + x^3 + x + 1$):

1. **Per-Byte Linear Polynomial:** For each byte $j \in [0..31]$, draw random $a_{1,j} \in \mathrm{GF}(2^8)$ via `SecureRandom` and evaluate $f_j(x) = P[j] \oplus \text{gfMul}(a_{1,j}, x)$ at $x \in \{1, 2, 3\}$:
   * **Share 1 (`x=1`):** Saved locally to `~/.smartvault/v32/pepper_share_1.svp` (`49` bytes: `"SV32SHP\0"` [8B] || `0x01` [1B] || $y_1$ [32B] || `SHA-256("SV32-SHARE-CHK" || 0x01 || y_1)[0..7]` [8B]) with POSIX `600` / Windows owner ACLs.
   * **Share 2 (`x=2`):** Saved in the same `49`-byte checksummed `.svp` format to an owner-selected external device/path (path hint stored in `.share2_location.cfg`, defaulting to `~/.smartvault/v32/external_token_share_2.svp`).
   * **Share 3 (`x=3`):** Returned once at arming as a Base32-encoded token (`SV32-S3-...`) carrying `35` raw bytes ($y_3$ [32B] || `SHA-256("SV32-S3-CHK" || 0x03 || y_3)[0..2]` [3B]).
2. **Lagrange Interpolation at $x=0$ & Commitment Check:** Any two distinct shares $(x_1, y_1), (x_2, y_2)$ (`1+2`, `1+3`, or `2+3`) recover each byte via:
   $$P[j] = \text{gfMul}\!\left(y_1[j],\; x_2 \cdot (x_1 \oplus x_2)^{-1}\right) \oplus \text{gfMul}\!\left(y_2[j],\; x_1 \cdot (x_1 \oplus x_2)^{-1}\right)$$
   Verified against `header.pepperCommitment = SHA3-256(P)` via `MessageDigest.isEqual` before running `Argon2idKdf`. Single shares and single-byte corruptions fail share checksums and/or `SHA3-256` verification immediately; `P` and polynomial buffers are wiped in `finally`.

### Plausibly Deniable Dual-Envelope Header Layout (`DuressVaultStorageV32`)
Every V3.2 header (`~/.smartvault/v32/vault_v32.header`, magic `"SVLT32\0"`) maintains an exact **`16,928`-byte** size at `shieldLevel = 0`, indistinguishable whether an Alternate Workspace was armed or omitted:

```text
vault_v32.header ("SVLT32\0", 16,928 bytes fixed at shieldLevel = 0)
├── Header Scalars & Cryptographic Anchors
│   ├── shieldLevel (4B) | failedAttempts (4B) | hardLocked (1B)
│   ├── vaultSalt (16B) | pepperCommitment (32B SHA3-256) | auditGenesisHash (32B)
│   └── ownerPublicKeyBytes (44B X25519 X.509)
├── Pair A & Pair B (CSPRNG-Randomized Placement; 8,348 bytes per pair)
│   ├── envelopeA/B (96B)  = baseIv[16B] || AES-CTR_{KEK_0}(seed[32B] || manifestKey[32B] || envNonce[16B])
│   ├── commitA/B   (32B)  = HMAC-SHA256(P, "SV32-WS-COMMIT" || seed || envNonce)
│   └── manifestA/B (8208B)= manIv[16B] || AES-CTR_{manifestKey}(padded SV32MAN\0 || role || slots...)
└── Bloom Filter & Challenge List
    ├── bloomHmacKey (32B) | fixed-width passwordBloomFilter (32B padded)
    └── challengePubKeys (0 at arming; 44B X25519 per active shield ratchet)
```

* **Zero Single-vs-Dual Distinguishers:** If no Alternate password is provided at arming, its 96-byte envelope, 32-byte commitment, and 8,208-byte manifest are filled with CSPRNG bytes. Both envelopes sit under randomized Pair A / Pair B placement, and encrypted slots are named `~/.smartvault/v32/v32_slot_<16-hex>.vault` using `KeyCommittingAead` (`"SV31SLOT"`), hiding file counts and workspace ownership on disk.
* **Shared X25519 Shield Peel & Recovery (`RecoveryDialogV32`):** `ratchetCtrShieldLayer` wraps both 96-byte envelopes jointly using `V32_CTR_LAYER_i`. Upon valid unlock at `shieldLevel > 0`, `completeRealUnlock` peels the shared X25519 CTR layers off *both* `envelopeA` and `envelopeB` before resetting `shieldLevel = 0`, keeping the dormant workspace unlockable. `RecoveryDialogV32` explicitly enables hidden files (`setFileHidingEnabled(false)`) with `*.svkey` filters inside `~/.smartvault/keys/` to recover shift suffixes from `owner_private_key_v32.svkey`.

### Unlock Routing & Silent `COERCION_ACCESS` Audit Flow
1. **Primary Workspace:** Unwraps primary `KeyCommittingAead` slots, restores files to disk with full read/write access (Add Files, Remove Selected, Change Password, Re-Lock, Auto Re-Lock), and cleans `session_files/`.
2. **Alternate Workspace (Coercion Defense):** Unwraps secondary `KeyCommittingAead` files with **full read/write access** and zero visual differences in badges or UI logs (no `"Honey"`, `"Decoy"`, `"Canary"`, or `"Duress"` text). Silently derives `tokenId` via `CanaryTokenInjector`, appends `verdict=COERCION_ACCESS` into `ForwardSecureAuditLog` (`~/.smartvault/v32/audit_chain.log`), and—when `SMARTVAULT_CANARY_URL` is configured—also records `audit_telemetry.log` and dispatches an async non-blocking 2-second HTTP GET webhook ping.
3. **Wrong Password Fallback:** Evaluates both 96-byte envelopes without throwing `AEADBadTagException` and falls back to exact-size `HoneyDteCodec` + `CanaryTokenInjector` decoys inside `~/.smartvault/v32/session_files/` while verifying audit chain integrity via `Ctrl+Shift+V`.

---

## 9. V3.3 Offline Bloom Hardening & C++20 Evaluation

SmartVault v3.3.0 binds the positional Bloom filter and its ciphertext to the reconstructed Shamir $(2,3)$ pepper $P$. The previous `(K_BF, B)` representation exposed a plaintext 32-byte Bloom key and a 32-byte Bloom bitset in the vault header, allowing a cached pepper or leaked header to create an offline password-candidate oracle.

### Pepper-Derived Bloom Envelope (`PepperedBloomFilter`)
For a reconstructed 32-byte pepper $P$, V3.3 derives independent keys with HKDF-SHA256:

$$\text{PRK}=\text{HMAC-SHA256}(P,\; S_{\text{bloom}})$$
$$K_{\text{BF}}=\text{HKDF-Expand}(\text{PRK},\;\text{"SMARTVAULT-V33-BLOOM-K"},\;32)$$
$$K_{\text{enc}}=\text{HKDF-Expand}(\text{PRK},\;\text{"SMARTVAULT-V33-BLOOM-E"},\;32)$$

The password Bloom filter $B$ is then encrypted with AES-256-GCM under $K_{\text{enc}}$, using a fresh 12-byte nonce and a domain-separated header AAD. The fixed V3.3 AEAD blob is 60 bytes (`12-byte nonce || 32-byte ciphertext || 16-byte GCM tag`) and replaces both the plaintext Bloom key and plaintext filter in the header. Single-workspace and dual-workspace headers are therefore identical in size at **16,874 bytes**.

Without $P$, an offline attacker cannot derive $K_{\text{BF}}$, construct candidate filters, or verify $K_{\text{enc}}$-authenticated Bloom material. The AES-GCM ciphertext, nonce, and tag are computationally indistinguishable from the corresponding pseudorandom header bytes under the AES/GCM assumptions, and reveal neither $B$ nor a password-candidate ordering. Candidate testing no longer has a Bloom-derived offline acceptance/rejection boundary; the attacker must instead rely on indistinguishable vault-oracle behavior and unknown Shamir shares.

### Empirical C++20 Benchmark Summary
The zero-dependency C++20 suite in `benchmarks/cpp-attacker-sim/` uses `crypto_primitives_v33.hpp`, `offline_attacker_v33.cpp`, and `mem_scrubber_probe_v33.cpp`. Its evaluation is recorded in `benchmarks/output/cpp_v33_eval_report.md`:

* **Offline Bloom candidate filter:** Over a 500,000-candidate dictionary, v3.2's plaintext public `(K_BF, B)` state yielded a 141,389 guesses/sec matching-bucket result and **99.9998% candidate reduction** (matching bucket $n_b=1$). With the v3.3 AEAD blob and no pepper, the suite reported **0 offline candidate tests and 0% reduction**.
* **Shamir single-share resistance:** The suite made **1,000,000 guesses** for a reconstructed pepper from a single share and observed **0 matches** at approximately **1.817 million guesses/sec**.
* **Dual-envelope and CTR oracles:** 100,000 wrong-password trials for each model produced **0 decryption exceptions** for both single and dual headers, with observed byte entropy above 7.98 bits/byte and chi-square results within the report's 255-degree-of-freedom model.
* **Locked-RAM memory hygiene:** Across 1,000 trials, `VirtualLock`/`mlock` plus `SecureBuffer<32>` reported **1,000/1,000 pages locked** and **0 residual RAM matches**. The baseline reported 0/1,000 locked pages and all 1,000 residual matches. This result confirms the memory-scrubbing mechanism in the evaluation; it does not make the host or the OS physically uncompromised.

---

## 10. V3.3.1 Hardening Release (2026-12-05)

SmartVault v3.3.1 is a separate hardening release stored under `~/.smartvault/v331/`; it does not claim or perform migration into the V3.2 or V3.3 workspace formats.

### External Share, Atomic Initialization, and State
* **Enforced External Share 2:** V3.3.1 initialization requires Share 2 to be placed on external storage; Share 2 is not accepted merely as a convenience copy inside the normal local workspace.
* **Crash-Safe Atomic Initialization:** Header, share, owner, and state artifacts are created with atomic sibling-temporary writes and overwrite protection, preserving an existing workspace instead of silently replacing initialized state after partial setup.
* **Persistent Attempt Accounting:** Failed attempts and hard-lock state are retained in the V3.3.1 workspace rather than being reconstructed as transient UI state.
* **X25519 Ratcheting and Recovery:** The V3.3.1 release wires X25519 challenge ratcheting and owner recovery to persistent shield and recovery state.

### Pepper-Bound Manifest and Path-Bound Slots
The reconstructed Shamir pepper continues to protect the V3.3 pepper-bound Bloom AEAD. V3.3.1 additionally derives integrity material for the encrypted manifest and binds slot encryption to the full protected path:

$$M_{\text{manifest}}=\text{HMAC-SHA256}(P,\;\text{"V331-MANIFEST-MAC"}\;\|\;\text{canonical manifest bytes})$$
$$\text{AAD}_{\text{slot}}=\text{"V331-SLOT-AAD"}\;\|\;\text{canonical slot path}\;\|\;\text{slot index}$$

The manifest MAC is verified before state or file metadata is trusted. AES-GCM slot AAD is bound to the canonical slot path, preventing an encrypted slot blob from being accepted as-is at a substituted path or slot index. This complements, rather than replaces, the V3.3 pepper-bound Bloom blob and the existing X25519/CTR ratchet protections.

### Owner-Verifiable Forward-Secure Audit Evidence
`ForwardSecureAuditLogV331` maintains an append-only, hash-linked audit chain with forward-ratcheted HMAC keys in the V3.3.1 workspace. Owners can verify chain continuity and detect rewritten or deleted historical entries; newly recorded events inherit the verifier state without exposing plaintext passwords or guessing candidates.

### C++20 v3.3.1 Empirical Summary
The zero-dependency C++20 suite in `benchmarks/cpp-attacker-sim/` validates the hardening against the recorded results in `benchmarks/output/cpp_v331_eval_report.md`:

* **Offline Bloom filtering:** A 500,000-candidate dictionary gave v3.2 public-filter throughput of 122,050 guesses/sec with one matching bucket and **99.9998% candidate reduction**. The v3.3.1 60-byte AEAD blob without pepper left **0 testable candidates and 0% reduction**.
* **Shamir single-share guessing:** 1,000,000 guesses produced **0 matches** at **1,651,280 guesses/sec**.
* **Structured header CTR sanity:** The 16,874-byte single and dual workspace models had measured byte entropy of 7.99102 and 7.99075 bits/byte, chi-square values of 209.03141 and 214.34135 (255 df), 100,000 CTR guesses per model, and **0 authentication exceptions**. This is a sanity result, not a formal indistinguishability proof.
* **Locked-RAM forensic check:** `SecureBuffer<32>` with `VirtualLock`/`mlock` reported 1,000/1,000 locked buffers and **0 residual matches** across 1,000 trials. The baseline reported 0/1,000 locked buffers and 1,000 residual matches. The report explicitly limits this to the dedicated locked test arena, not process-wide memory erasure.

---

## 11. V3.3.2 Final Hardening Release (2026-12-05)

SmartVault v3.3.2 uses a separate `~/.smartvault/v332/` workspace. It does not claim or perform automatic migration from V3.2, V3.3, or V3.3.1 directories.

### External Share 2 and Fixed Header Layout
V3.3.2 verifies external Share 2 through `FileStore` and writes the share directly in memory using `StandardOpenOption.CREATE_NEW`, preventing an in-place overwrite of an existing external Share 2 file. The serialized single and dual workspace headers are fixed and padded to **17,505 bytes**, reducing header-size ambiguity and retaining the pepper-bound Bloom and workspace integrity layout.

### Full Slot Verification Before Deletion
Before plaintext deletion or replacement, V3.3.2 completes full AEAD decryption and integrity verification for every affected slot. A successful plaintext result is not replaced unless the corresponding slot verification succeeds. This ordering ensures that a failed integrity check does not produce a post-delete plaintext rollback path.

### Owner-Pinned Forward-Secure Audit Journal (`ForwardSecureAuditLogV332`)
The V3.3.2 audit journal pins verification state to the owner by sealing the initial chain key and deriving the owner binding as:

$$k_0^{\text{sealed}}=\text{EncryptOwnerSeal}(k_0)$$
$$H_0=\text{SHA-256}(k_0^{\text{sealed}})$$

Each append is committed as a single atomic journal record. Coercion entries contain the recorded verdict and forensic counters but **no password-derived hashes**, preventing an attempted password from becoming a reversible or matchable audit identifier. Existing forward-secure ratchet behavior remains applicable to later records.

### Generation Re-Sealing and Attempt Accounting
V3.3.2 separates persistent internal state from visible UI shield transitions:

* Every state reseal increments the generation (`gen + 1`) and authenticates the new attempt state before committing it.
* The attempt-accounting pre-check validates an authenticated attempt MAC before work is accepted or persisted.
* X25519 ratchet state can advance independently of the visible shield transition, so a persistent or internal transition is not misrepresented as a user-visible one.
* Re-sealed state remains compatible with the fixed padded V3.3.2 header while preserving owner recovery and threshold-pepper reconstruction.

### Exact C++20 v3.3.2 Evaluation Summary
The corrected results from `benchmarks/output/cpp_v332_eval_report.md` are:

* **Offline Bloom filtering:** 500,000 of 500,000 dictionary entries are distinct. The public-filter evaluator reports 82,389 guesses/sec, one matching bucket, 99.9998% candidate reduction, and empirical $I(PW;B,K)=18.9316$ bits. The v3.3.2 AEAD blob with no reconstructed pepper yields 0 offline candidate tests and 0% reduction.
* **Unbiased one-sided DP sweep:** Independent-mask estimates report a sanitized q=0 Dice estimate with 200,000 draws and -0.00698 bits of bias, within the report's 0.06-bit tolerance. The epsilon sweep remains bounded by the report's one-sided live-Dice MAE and false accept/reject measurements.
* **Shamir Share-2 resistance:** 1,000,000 Share-2 guesses produce 0 matches at 1,615,585 guesses/sec.
* **Real Java header CTR sanity:** Java-exported fixtures are exactly 17,505 bytes for both single and dual workspaces. Measured entropy is 7.98796 and 7.98948 bits/byte; chi-square values are 293.33967 and 255.84273 (255 df); both 100,000-guess loops record 0 exceptions. These are empirical sanity checks, not formal indistinguishability proofs.
* **Scoped locked-RAM check:** `SecureBuffer<32>` with `VirtualLock`/`mlock` reports 1,000/1,000 locked buffers and 0 residual matches across 1,000 trials. The baseline reports 0/1,000 locked buffers and 1,000 residual matches. The report explicitly limits these findings to the dedicated locked test arena.

---

## 12. V3.4.0 Final Hardening Release (2026-12-06)

SmartVault v3.4.0 runs in its own `~/.smartvault/v340/` workspace and is the superseding hardening line after v3.3.2. It preserves Shamir $(2,3)$ threshold reconstruction and pepper-bound Bloom secrecy while strengthening fail-closed initialization, staged restore safety, and owner-verifiable audit anchoring.

### Core v3.4.0 Hardening
* **Fail-Closed Initialization + Atomic-Move Recovery:** Initialization and recovery writes are structured so partially completed state is never treated as successfully initialized state.
* **Collision-Safe Staged Restore:** Restore paths are staged and verified before plaintext replacement to avoid filename/slot collisions and unintended overwrite races.
* **Concurrent-Edit Preservation on Re-Seal:** Re-seal preserves valid concurrent file updates instead of flattening them into a stale pre-edit snapshot.
* **Display-Only Stealth Redaction:** Deceptive and coercion-sensitive indicators remain redacted in visible UI labels while preserving owner-verifiable audit evidence.

### Owner-Pinned Audit and Share-2 Witness
v3.4.0 keeps the owner-pinned audit root model and introduces explicit witness handling for Share-2 rollback detection:

$$H_{\text{audit-root}}=\text{SHA-256}(k_0^{\text{sealed}})$$

The audit root and witness metadata are signed under the owner's Ed25519 chain so independent verification can detect rollback or forged append sequences. Coercion entries intentionally avoid password-derived hashes, preserving forensic utility without converting password attempts into auditable match tokens.

### Verified C++20 Evaluation (`cpp_v340_eval_report.md`)

The exact measured results in `benchmarks/output/cpp_v340_eval_report.md` are:

* **Offline Bloom filtering:** 500000 / 500000 distinct dictionary entries; 33751 guesses/sec public-filter throughput; matching bucket 1; 99.9998% reduction; empirical $I(PW;B,K)=18.9316$ bits; and 0 offline candidate tests (0% reduction) without pepper.
* **Estimator sanity:** At q=0, 200000 independent draws report intersection-numerator bias of -0.00868 bits (tolerance 0.06).
* **Leaked-pepper one-sided sweep:** live FA/live FR pairs are (0.1290, 0.6560), (0.0760, 0.3960), (0.0100, 0.2400), (0.0000, 0.0440), and (0.0000, 0.0000) for epsilon0 values 0.25, 0.5, 1.0, 2.0, and inf, respectively.
* **Share-2 single-share guessing:** 1000000 guesses, 0 matches, 1513263 guesses/sec.
* **Actual Java SV340 header sanity:** both single and dual fixtures are 17874 bytes; entropy 7.98923 and 7.98800 bits/byte; chi-square 274.04252 and 296.01320 (255 df); 100000 CTR guesses each; 0 exceptions.
* **Scoped locked-RAM forensic check:** `SecureBuffer<32>` yields 1000/1000 locked buffers with 0 residual matches across 1000 trials; baseline yields 0/1000 locked buffers with 1000 residual matches.

---

## 13. V4.0.0 Post-Quantum Core & Living CBOM (2026-12-28)

SmartVault v4.0.0 (`v4-core/src/com/smartvault/v4/`) upgrades the cryptographic core to pure standard-library **JDK 25+ LTS** (`--release 25`, zero external JARs) using its own `~/.smartvault/v400/` workspace and versioned `SV400\0\0\0` headers tagged with algorithm suite `0x02` (`Hybrid-X25519-MLKEM768+Ed25519-MLDSA65`). Legacy `v1`–`v3.4.0` modules remain preserved and compile under `--release 17` on Temurin 25 LTS.

### O(1)-Space Hybrid `X25519 + ML-KEM-768` Ratchet (`HybridKemProviderV400`)
Using JDK 25 `KeyPairGenerator.getInstance("ML-KEM-768")`, `KEM.getInstance("ML-KEM")`, `KeyAgreement.getInstance("X25519")`, and `KDF.getInstance("HKDF-SHA256")`, v4.0.0 performs a single hybrid encapsulation at setup (`Shield 0`):

$$\text{IKM} = \text{ss}_{\text{X25519}} \;\|\; \text{ss}_{\text{ML-KEM}} \;\|\; \text{ct}_{\text{ML-KEM}} \;\|\; \text{pk}_{\text{X25519}}$$
$$R_0 = \text{HKDF-SHA256}(\text{IKM},\; S_{\text{vault}},\; \text{"SV400-HYBRID-R0"})$$

On each shield ratchet step $t \to t+1$, the engine unwraps the 60-byte encrypted state $R_t$, derives `shiftChar_t` from $R_t$, advances $R_{t+1} = \text{HKDF-Expand}(R_t,\; \text{"SV400-RATCHET"} \| t)$, overwrites the fixed 60-byte header slot with wrapped $R_{t+1}$, and wipes $R_t$. Deriving `shiftChar_t` before advancing ensures post-ratchet state compromises cannot invert past shift characters, while keeping the serialized `SV400` header strictly O(1) at **`26,995` bytes** across single/dual workspaces and all shield levels:

* Public/ciphertext sizes: `X25519` (`44B` pub / `48B` priv), `ML-KEM-768` (`1206B` pub / `86B` priv / `1088B` ct), `Ed25519` (`44B` pub / `48B` priv / `64B` sig), `ML-DSA-65` (`1974B` pub / `54B` priv / `3309B` sig).
* Owner keystore: `~/.smartvault/keys/owner_private_key_v400.svkey` encrypted with Argon2id (`64 MiB`, `t=3`) + AES-256-GCM.

### Hybrid `Ed25519 + ML-DSA-65` Audit Root & Witness Signatures (`HybridAnchorSignerV400`)
Both the owner-pinned audit root (`SHA-256(sealed_k0) || genesisHash` in `ForwardSecureAuditLogV400`) and the external Share 2 monotonic rollback witness (`external_token_share_2.svp.witness`) carry **both** `Ed25519` (`64B`) and `ML-DSA-65` (`3309B`) signatures. Verification evaluates both algorithms independently without short-circuiting and catches `SignatureException` per algorithm so tampering with either signature returns `false`. Re-sealing (`sealWorkspace`) advances the external witness alongside the updated header so legitimate re-locks remain strictly synchronized.

### Living CBOM Exporter (`CbomExporterV400`)
`CbomExporterV400` exports zero-dependency JSON and CSV reports aligned with **RBI Q-SAFE / SETU Annex III (Domains A–E)**:
* **Domain A:** Inventory & suite code (`0x02`)
* **Domain B:** Key, ciphertext, tag, and KDF parameters
* **Domain C:** JDK provider, standard reference (FIPS 203/204, RFC 7748/8032/9106/5869), and quantum status
* **Domain D:** Usage context and rotation timestamp
* **Domain E:** Mosca's Inequality risk tag (`SHORT` / `MEDIUM` / `LONG`)

### V4.0.0 Audit Fixes & Hardening
* **Unlock-time Share 2 `FileStore` check:** `VaultStorageV400.validateShare2FileStoreForUnlock` re-verifies volume separation on unlock and password change.
* **Stealth & zero network exfiltration:** Neutral window title (`"SmartVault"`), unconditional alternate workspace routing (never disabled by `SMARTVAULT_STEALTH_MODE`), display-only stealth keyword redaction, and purely offline AES-256-CTR fallback sessions (zero `HoneyDteCodec` / `SMARTVAULT_LLM_URL` HTTP POSTs).

### Verified C++20 v4.0.0 Evaluation (`cpp_v400_eval_report.md`)
* **Offline Bloom filtering:** `500000 / 500000` distinct dictionary entries; `68497 guesses/sec` public-filter throughput; matching bucket `1`; `99.9998%` candidate reduction; empirical $I(PW;B,K) = 18.9316$ bits; `0` offline candidate tests (`0%` reduction) without pepper.
* **Estimator sanity:** `q=0` exact Dice; `200000` independent draws; intersection-numerator bias `-0.00868` bits (tolerance `0.06`).
* **Leaked-pepper one-sided DP sweep:** live FA / live FR pairs `(0.1290, 0.6560)`, `(0.0760, 0.3960)`, `(0.0100, 0.2400)`, `(0.0000, 0.0440)`, and `(0.0000, 0.0000)` at $\varepsilon_0 \in \{0.25, 0.5, 1.0, 2.0, \infty\}$.
* **Shamir (2,3) single-share guessing:** `1000000` guesses, `0` matches, `1235738 guesses/sec` (`PASS`).
* **Actual Java `SV400` header CTR sanity:** both single and dual fixtures are **`26995` bytes**; entropy `7.99203` and `7.99200` bits/byte; chi-square `299.56922` and `299.72095` (255 df); `100000` CTR guesses each; `0` exceptions (atomic output checksum `14302461727095273251`).
* **4 KiB page-aligned memory scrubber probe (`mem_scrubber_probe_v400.cpp`):** Allocates each trial buffer on its own 4 KiB page boundary (`VirtualAlloc` / `posix_memalign`) and applies/releases `VirtualLock`/`mlock` per page so no OS page is shared across sibling buffers. Results across `1000` trials: **`44/1000` distinct locked pages** (reflecting OS default locked-memory limits), **`0` residual matches (`PASS`)**, **`3679.3 ns/op`**, checksum sink `0`.

