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
If an incoming guess is shorter than `shieldLevel` or fails an outer HKDF layer decryption before reaching PBKDF2, V2 still executes `deriveCoreKekWithPepper(guess)` before returning an error. This prevents an attacker from measuring response latency to detect whether outer shield characters or password length matched.

---

## 2. Keyed Positional Bigram Bloom Filter

To evaluate proximity without storing the plaintext password:

1. Pad input $x$ with boundary sentinels: $\tilde{x} = \text{"\^"} \| x \| \text{"\$"}$.
2. For each adjacent bigram at index $i$, compute an HMAC-SHA256 tag under the random 256-bit key $K_{\text{bloom}}$:
   $$h_i = \text{HMAC-SHA256}(K_{\text{bloom}}, \tilde{x}[i..i+1] \| \text{"@"} \| \lfloor i/2 \rfloor)$$
3. Set two bit indices in a 256-bit `BitSet`: $h_i[0] \land \text{0xFF}$ and $h_i[1] \land \text{0xFF}$.
4. Compute similarity between the stored filter $B_{\text{pwd}}$ and guess filter $B_g$ using the **Sørensen–Dice coefficient**:
   $$\text{Sim}(B_{\text{pwd}}, B_g) = \frac{2 |B_{\text{pwd}} \cap B_g|}{|B_{\text{pwd}}| + |B_g|}$$

---

## 3. Order-2 Markov Behavioral Sequence Classifier

`MarkovSequenceAnalyzer` trains an Order-2 character transition model over printable ASCII characters ($|V| = 95$) with Add-1 Laplace smoothing:

$$\log P(c_t \mid c_{t-2}, c_{t-1}) = \log \left( \frac{\text{count}(c_{t-2} c_{t-1} c_t) + 1}{\sum_{c \in V} \text{count}(c_{t-2} c_{t-1} c) + 95} \right)$$

Given a failed attempt history $H = (g_1, \dots, g_m)$, V2 computes three signals:
* **Average Normalized Log-Likelihood ($\bar{\ell}$):** Distinguishes common dictionary/Markov passwords from idiosyncratic human passphrases.
* **Descending Probability Monotonicity:** Fraction of consecutive pairs satisfying $\ell(g_i) \le \ell(g_{i-1}) + 0.12$. Automated Markov/PCFG crackers enumerate candidates in approximately descending probability order.
* **Stem Jumps & Single-Char Steps:** Computed via Levenshtein edit distance between consecutive attempts ($d = 1$ indicates sequential probing; $d \ge 4$ indicates root switching across wordlist entries).
