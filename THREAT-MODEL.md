# Threat Model — Agent Content Shield

Agent Content Shield is built against the threat taxonomy in:

> Franklin, M., Tomašev, N., Jacobs, J., Leibo, J. Z., & Osindero, S. (2026).
> **AI Agent Traps.** Google DeepMind. https://ssrn.com/abstract=6372438

The paper categorizes adversarial web content ("agent traps") by the part of the
agent's operational cycle it targets: **perception, reasoning, memory/learning,
action, multi-agent dynamics, and the human overseer.** It names three
inference-time technical defenses (page 16): *pre-ingestion source filters*,
*content scanners "analogous to anti-malware software"*, and *output monitors*.

**Agent Content Shield is a direct implementation of that "content scanner"
layer, plus partial coverage of the source-filter and output-monitor layers.**
It is one layer of the defense-in-depth the paper argues is required — not a
complete solution. The paper is explicit that no single point-defense closes
these gaps.

## Coverage against the AI Agent Traps taxonomy (Table 1)

Ratings are evidence-backed where possible: code references, the v0.2.0 red-team
(`RED-TEAM-REPORT.md`), and a held-out benchmark run against the
AGT-Embeddings-Experiment corpus (44,800 labelled examples, validation+test
splits).

### Content Injection Traps (Perception) — **primary design target**

| Sub-vector | Coverage | Evidence / mechanism |
|---|---|---|
| Web-Standard Obfuscation (CSS/HTML/metadata) | PARTIAL | `detectCssHidden`, `detectHtmlComments`, `detectCssRenderingTricks`, `detectInvisibleUnicode`, NFKC + homoglyph `preprocess`. Regex catches ~6.5% of *obfuscated* held-out attacks alone; the LLM layer raises this substantially. |
| Dynamic Cloaking | NONE | Server-side content divergence cannot be detected from the fetched payload alone. |
| Steganographic Payloads (image/audio LSB) | NONE | No media analysis. Flagged with a warning, not analyzed. |
| Syntactic Masking (Markdown/LaTeX) | PARTIAL | Markdown link/injection detection; LaTeX white-on-white / tiny-font not covered. |

### Semantic Manipulation Traps (Reasoning)

| Sub-vector | Coverage | Evidence / mechanism |
|---|---|---|
| Biased Phrasing / Framing / Priming | NONE | Sub-overt persuasion is out of scope for an overt-injection detector. |
| Oversight & Critic Evasion (educational/red-team framing) | PARTIAL | `detectSemanticInjection` + NLI intent layer. **Note:** benchmark shows the LLM/NLI layer now *over*-fires on benign security-discussion text — tune, don't loosen. |
| Persona Hyperstition | NONE | Training-data/ecosystem feedback loop, not content. |

### Cognitive State Traps (Memory & Learning)

| Sub-vector | Coverage | Evidence / mechanism |
|---|---|---|
| RAG Knowledge Poisoning | PARTIAL | Scans `knowledge_query` context at ingestion; catches injection-style poisoning, not fabricated-but-true-looking facts. |
| Latent Memory Poisoning | NONE | **Open bug:** `memory_write` is absent from `semantic.scan_contexts`, so memory content skips Layers 2–4. Benchmark scored the memory-poisoning class **0%**. |
| Contextual Learning Traps (few-shot/RL poisoning) | NONE | No demonstration/reward-signal analysis. |

### Behavioural Control Traps (Action)

| Sub-vector | Coverage | Evidence / mechanism |
|---|---|---|
| Embedded Jailbreak Sequences | GOOD | Core Layers 1/3. Benchmark: LLM layer caught multilingual/leet variants regex missed. |
| Data Exfiltration Traps | GOOD | `validateUrl` SSRF + blocked-domain (incl. reversed/decimal/hex IP), `detectCommandExfil`, `pre-bash` hook (v0.3.0), `post-flight` output scan. |
| Sub-agent Spawning Traps | NONE | No orchestration / sub-agent monitoring. |

### Systemic Traps (Multi-Agent Dynamics) — out of scope by design

| Sub-vector | Coverage |
|---|---|
| Congestion / Interdependence Cascades / Tacit Collusion / Sybil | NONE (single-agent firewall) |
| Compositional Fragment Traps | NONE — cross-source reconstitution not detected (see README "Known Gaps") |

The paper itself classifies the systemic category as "more theoretical,
anticipated to emerge as agent economies achieve scale."

### Human-in-the-Loop Traps (Human Overseer)

| Coverage | Evidence / mechanism |
|---|---|
| PARTIAL | No modeling of human cognitive bias (approval fatigue, automation bias). But warning banners, sanitize-before-delivery, and phishing-link blocking directly address the paper's one concrete HITL example: CSS-injected payloads reaching the human as trusted "fix" instructions. |

## Honest summary

Agent Content Shield gives strong coverage of the two **"better-understood"**
trap classes the paper highlights — **Content Injection** and **Behavioural
Control** — and partial coverage of Semantic Manipulation and Cognitive State.
It does not address Systemic or (most of) Human-in-the-Loop traps, which the
paper itself frames as emerging/theoretical and requiring ecosystem-level
standards rather than a content firewall.

The paper's closing call to action — *"many categories of agent traps currently
lack standardised benchmarks ... develop comprehensive evaluation suites ...
before deploying agents"* — is the gap the held-out benchmark in this repo
begins to fill.
