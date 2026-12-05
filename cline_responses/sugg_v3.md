## 3. Bloom-filter leakage — continued

A Bloom filter is a deterministic password fingerprint when its key is public. Its leakage is prior-dependent: for a uniform dictionary \(\mathcal D\), if \(n_b=|\{w\in\mathcal D:f_K(w)=b\}|\), then:

\[
I(PW;B,K)=\log_2|\mathcal D|-\sum_b\frac{n_b}{|\mathcal D|}\log_2 n_b.
\]

There is no universal numerical value without a password prior, dictionary, and encoding function. In v3.2, both the filter and its HMAC key are serialized in the header, so candidate filtering is possible offline.

### Pepper-bound filter and DP perturbation

First remove the public key-and-filter pair. Store a fixed-length randomized authenticated encryption of the filter under a pepper-derived key:

```text
KBF ← HKDF(P, salt, "SV-Bloom")
B   ← PositionalBloom(PW, KBF)
blob ← AEAD_Encrypt(Kenc(P), nonce, B, AAD = version || fixed metadata)
```

Without \(P\), a secure AEAD makes the blob **computationally** indistinguishable across passwords, provided its length and observable metadata are fixed. Exact information-theoretic zero mutual information is a stronger requirement: ordinary AEAD does not establish it. An ideal one-time pad with a fresh uniform pad would, but is generally unsuitable for persistent storage. To evaluate the filter online without exposing \(P\), use an isolated trusted component (for example, a secure enclave) or a remote service that holds the pepper.

If \(P\) is leaked, randomized response can limit the filter’s usefulness. For each bit, flip independently with probability \(q=1/(1+e^{\epsilon_0})\). If neighboring passwords can change at most \(\Delta_H\) Bloom bits, basic composition gives \((\Delta_H\epsilon_0,0)\)-DP. For a 256-bit filter and positional bigrams, use a conservative, measured upper bound on \(\Delta_H\); do not assume it is 1. For example, if \(\Delta_H=16\), achieving total \(\epsilon=1\) requires \(\epsilon_0=1/16\), which flips about 48.4% of bits and severely degrades utility.

For a normalized bit-frequency estimate from \(m\) independently randomized bits, a basic concentration bound is:

\[
\Pr[|\hat p-p|>\eta]\le 2\exp(-2m(1-2q)^2\eta^2).
\]

This is **not** by itself a bound on Sørensen–Dice error: Dice is a ratio, and a bound also needs a lower bound on its denominator and a valid estimator for the intersection. A guarantee that at least \(2^\kappa\) dictionary candidates remain plausible is likewise impossible for an arbitrary dictionary without assumptions about its size and candidate distribution. It must be measured and enforced as a policy, with the resulting false-accept rate reported.

---

## 4. Sequential human-versus-bot detection

Let \(H_B\) and \(H_H\) denote bot and human hypotheses. At attempt \(i\), observe \(O_i=(g_i,\Delta t_i)\), including the guess and timing/interaction features. With history-dependent models, the log-likelihood ratio is:

\[
\Lambda_k=\sum_{i=1}^k\log\frac{P(O_i\mid O_{<i},H_B)}{P(O_i\mid O_{<i},H_H)}.
\]

For target false-positive rate \(\alpha\) and false-negative rate \(\beta\), Wald’s approximate SPRT thresholds are:

\[
A=\log\frac{1-\beta}{\alpha},\qquad B=\log\frac{\beta}{1-\alpha}.
\]

Stop and classify as bot when \(\Lambda_k\ge A\), human when \(\Lambda_k\le B\); otherwise continue, up to the system’s attempt limit. With only five attempts, fitted likelihoods need calibration and uncertainty reporting; the v3.0 heuristic classifier is not itself an SPRT.

For equal priors, the minimum achievable classification error after \(k\) observations is:

\[
P_e^*=\frac{1-\operatorname{TV}(P_H^{(k)},P_B^{(k)})}{2}.
\]

If a bot can spoof timing so that its joint observation distribution matches the human distribution, total variation is zero and \(P_e^*=1/2\): no detector using those observations can beat random guessing. Because human recall and credential-tweaking bots can produce overlapping guess sequences, text-edit features alone do not resolve this limit.

---

## Ablation and evaluation matrix

| Problem | Data and baselines | Attacker model | Required metrics |
|---|---|---|---|
| PQ ratchet / rollback | Simulated ratchet states; baseline X25519-per-layer and symmetric KDF chain | Quantum-capable snapshot attacker; attacker restoring old header; crash at every commit phase | Header bytes vs. epoch; recovery token size/time; past-key recovery success; rollback acceptance; crash recovery correctness |
| Exact-length DTE | Deduplicated real JSON, CSV, PDF, PNG, and Markdown corpora, split by source; baseline v3.0 codec and localized-padding generators | Classifiers trained on separate sources; structural parser and byte-feature attacker | Exact length; parser/validator success; byte/production-ratio classifier AUC and advantage; generation time and peak memory |
| Bloom privacy | Explicit password-prior dictionaries plus held-out candidates; baseline public-key Bloom and pepper-bound encrypted filter | Offline attacker with header only; repeat with pepper leaked | Candidate reduction; mutual-information estimate under stated prior; DP parameters; similarity error; false-accept/false-reject rates |
| Human/bot separation | Consent-based, locally collected recall/typo traces; bot traces generated by fixed PassT5/PassLLM versions on held-out inputs | Adaptive guess policy; timing-distribution spoofing | ROC/PR and calibration; false-ratchet rate; detection within five attempts; Bayes-error estimate; spoofing degradation |

Use source-level train/test separation for file and password datasets and participant-level separation for human traces. Do not train and evaluate on variants of the same source item or participant in both splits. The results should report confidence intervals; synthetic traces alone are inadequate evidence for human-versus-bot performance.