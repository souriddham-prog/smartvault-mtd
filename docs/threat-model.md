# SmartVault v4.0.0 Threat Model (2026-12-28)

## Scope and Versioning

This threat model applies to SmartVault **v4.0.0** (`v4-core`, JDK 25+ LTS) and its dedicated workspace at `~/.smartvault/v400/`.
It does not claim automatic migration from earlier workspaces.
Historical releases (`v1.0` through `v3.4.0`) are retained unchanged for audit lineage and are superseded by v4.0.0 for active deployment guidance.

## In-Scope Security Guarantees

* **Offline & Harvest-Now-Decrypt-Later Resistance:** Argon2id (`64 MiB`, `t=3`) + Shamir (2, 3) threshold pepper (`FileStore`-verified at both initialization and unlock) + pepper-bound Bloom AEAD (`0` offline dictionary tests without Share 2) + O(1)-space **Hybrid `X25519 + ML-KEM-768`** ratchet capsule (`suite 0x02`).
* **Hybrid Dual-Signature Integrity:** Both the owner-pinned audit root (`SHA-256(sealed_k0) || genesisHash`) and the external Share 2 monotonic witness (`external_token_share_2.svp.witness`) require **both `Ed25519` and `ML-DSA-65`** signatures to pass without short-circuiting.
* **Fixed O(1) Header Framing:** Serialized `SV400` headers stay exactly **`26,995` bytes** across single/dual workspaces and all shield levels, preventing workspace-mode or shield-depth size leakage.
* **Crash-Safe Lifecycle & Re-Lock Witness Sync:** Fail-closed initialization and strict `ATOMIC_MOVE` recovery, collision-safe staged restores with partial-restore scrub/cleanup, concurrent-edit preservation on `gen + 1` re-seal, and synchronized witness advancement on every re-lock.
* **UI Neutrality & Zero Network Exfiltration:** Neutral window title (`SmartVault`), unconditional alternate workspace routing (never disabled by `SMARTVAULT_STEALTH_MODE`), display-only stealth keyword redaction, and strictly offline AES-256-CTR fallback sessions (zero HTTP POSTs to `SMARTVAULT_LLM_URL`).
* **Living CBOM Transparency:** Zero-dependency RBI Q-SAFE / SETU Annex III (Domains A–E) JSON/CSV export with Mosca shelf-life risk tags (`SHORT` / `MEDIUM` / `LONG`).

## Explicit Boundaries and Non-Goals

* A whole-disk host snapshot rollback cannot be prevented by a local MAC alone; preventing rollback requires a physically separate Share 2 witness or a hardware monotonic counter.
* OS-level removable-media detection semantics differ by filesystem, virtualization layer, and hypervisor; `FileStore` checks reduce risk (at both init and unlock) but are platform-dependent.
* OS default locked-memory quotas (`VirtualLock` working-set limits / `RLIMIT_MEMLOCK`) constrain how many distinct 4 KiB pages remain pinned simultaneously (`44/1000` locked in the unprivileged v4.0.0 probe), though every trial page is barrier-wiped with `0/1000` residual matches.
* Scoped locked-RAM C++ scrubber verification is not a process-wide JVM heap erasure guarantee.
* Archived historical code paths (`v1-prototype/`, `v2-core/`, `v3-core/`, and prior `v3.x` evaluators) remain preserved for lineage and reproducibility.

## Evidence from v4.0.0 C++20 Evaluation

Source: `benchmarks/output/cpp_v400_eval_report.md`

* Offline candidate filtering: `500000 / 500000` unique dictionary entries, `68497 guesses/sec`, matching bucket `1`, `99.9998%` reduction, and empirical $I(PW;B,K) = 18.9316$ bits.
* Estimator sanity: `q=0` exact Dice; `200000` independent draws; intersection-numerator bias `-0.00868` bits (tolerance `0.06`).
* Without reconstructed pepper: `0` offline candidate tests and `0%` reduction.
* Share-2 single-share guessing: `0 / 1000000` matches at `1235738 guesses/sec` (`PASS`).
* Java `SV400` header sanity: both single and dual fixtures are `26995` bytes; entropy `7.99203` and `7.99200` bits/byte; chi-square `299.56922` and `299.72095` (255 df); `100000` CTR guesses each; `0` exceptions (checksum `14302461727095273251`).
* 4 KiB page-aligned scrubber probe (`VirtualLock`/`mlock`): `1000` trials, `44/1000` distinct locked pages, `0` residual matches (`PASS`), `3679.3 ns/op`.

## Historical Lineage Note (`v3.4.0` → `v4.0.0`)

`v3.4.0` (`~/.smartvault/v340/`, JDK 17 LTS, `SV340` `0x01`, `17,874`-byte header) introduced the `RatchetKemProvider` (`X25519`) and `AnchorSignerProvider` (`Ed25519`) seams that `v4.0.0` fulfills on JDK 25+ LTS with Hybrid `X25519 + ML-KEM-768` (FIPS 203 / JEP 496) and Hybrid `Ed25519 + ML-DSA-65` (FIPS 204 / JEP 497).
