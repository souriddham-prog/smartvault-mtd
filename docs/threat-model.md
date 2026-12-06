# SmartVault v3.4.0 Threat Model (2026-12-06)

## Scope and Versioning

This threat model applies to SmartVault v3.4.0 and its dedicated workspace at `~/.smartvault/v340/`.
It does not claim automatic migration from earlier workspaces.
Historical releases (`v1.0` through `v3.3.2`) are retained unchanged for audit lineage and are superseded by v3.4.0 for active deployment guidance.

## In-Scope Security Guarantees

* Offline brute-force resistance without external Share 2 pepper material.
* Display-only stealth redaction in user-visible UI and logs.
* Fail-closed initialization and atomic-move recovery behavior.
* Collision-safe staged restore of encrypted/plaintext paths.
* Concurrent-edit preservation during re-seal.
* Owner-pinned Ed25519-signed audit root verification.
* Share-2 Ed25519-signed monotonic rollback witness verification.

## Explicit Boundaries and Non-Goals

* A whole-disk host snapshot rollback cannot be prevented by a local MAC alone.
* Preventing rollback across host snapshots requires a physically separate Share 2 witness or a hardware monotonic counter.
* OS-level removable-media detection semantics differ by filesystem, virtualization layer, and hypervisor; `FileStore` checks reduce risk but are platform-dependent.
* Scoped locked-RAM C++ scrubber verification is not a process-wide JVM heap erasure guarantee.
* Archived historical code paths, including prior evaluators such as `offline_attacker_v33.cpp`, remain preserved for lineage and reproducibility and are not rewritten in-place.

## Evidence from v3.4.0 C++20 Evaluation

Source: `benchmarks/output/cpp_v340_eval_report.md`

* Offline candidate filtering: 500000 / 500000 unique dictionary entries, 33751 guesses/sec, matching bucket 1, 99.9998% reduction, and empirical $I(PW;B,K)=18.9316$ bits.
* Without reconstructed pepper: 0 offline candidate tests and 0% reduction.
* Share-2 single-share guessing: 0 / 1000000 matches at 1513263 guesses/sec.
* Java SV340 header sanity: both fixtures are 17874 bytes, entropy 7.98923 and 7.98800 bits/byte, chi-square 274.04252 and 296.01320 (255 df), 100000 CTR guesses each, and 0 exceptions.
* Scoped scrubber check: 0 / 1000 residual matches for `SecureBuffer<32>` versus 1000 / 1000 baseline residual matches.

## Post-Quantum Transition Plan (v4.0.0)

v3.4.0 introduces explicit provider seams intended for post-quantum migration while remaining on JDK 17 LTS:

* `RatchetKemProvider` currently backed by X25519.
* `AnchorSignerProvider` currently backed by Ed25519.

Planned v4.0.0 transition target on JDK 25 LTS:

* Hybrid `X25519 + ML-KEM-768` key encapsulation via JEP 496.
* `ML-DSA-65` signatures via JEP 497.

These provider seams are designed as drop-in upgrade points so higher-level state flow, auditing, and workspace semantics can remain stable while cryptographic primitives transition.