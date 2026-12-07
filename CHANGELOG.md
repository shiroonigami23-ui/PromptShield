# Changelog

All notable changes to PromptShield are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versioning: [SemVer](https://semver.org/).

## [1.2.0] — 2026-12-07

### Added
- **Security console**: rebuilt dashboard with Lucide icons (bundled, works offline), light/dark themes, collapsible panels with remembered state, sidebar navigation and a mobile layout.
  - Playground for user messages, retrieved documents and model answers: risk meter with thresholds, signal list, highlighted poisoned sentence, protected strings, PII switch, Copy as cURL, Ctrl+Enter.
  - **Red-Team Arena**: keyword blocklist vs PromptShield on a built-in suite, per-obfuscation bars, filterable/searchable results with expandable rows, JSON export.
  - Live events with stage/action filters, search and pause; research-benchmark panel; API panel with copyable cURL.
- `POST /v1/redteam/run`, `GET /v1/redteam/mutations`, `GET /v1/benchmark` (bundled `models/benchmark_summary.json`).
- `promptshield/redteam.py` (built-in attack suite); 2 new tests (41 total).

## [1.1.0] — 2026-12-07

### Added
- `detect_pii` option on `scan_output` and `POST /v1/scan/output`: turn PII redaction off for bots that must share contact details; secrets, canaries, prompt leaks and unsafe content are still blocked.
- `Dockerfile` (CPU-only service image with health check) and a CI job that builds it and probes the API.
- README: Docker usage, integration pattern for Node / TypeScript backends, and end-to-end red-team results from a real RAG chatbot integration.
- Test for the PII opt-out (39 tests).

## [1.0.1] — 2026-12-07

### Fixed
- CI lint failure: ruff is now pinned (`ruff==0.16.9`) and `promptshield` / `mutators` are declared first-party for import sorting, so CI and local runs agree.
- GitHub Actions moved to `checkout@v5`, `setup-python@v6` and `upload-artifact@v5` (Node 24).

## [1.0.0] — 2026-12-07

### Added
- **Input guard**: normaliser (zero-width, homoglyphs, letter-spacing, leetspeak, base64/hex/rot13 views), 25 signature rules in 9 categories, hashed n-gram logistic-regression classifier.
- **Context guard** for retrieved data: attack-free segment model ("instruction vs content"), document classifier, out-of-fold stacker, spotlighting with random delimiters and datamarking.
- **Canary tokens** for system prompts.
- **Output guard**: canary / system-prompt overlap / fuzzy protected strings, 9 secret types, 7 PII types (incl. Aadhaar, PAN, Indian phones), exfiltration links and destructive code; PII redaction.
- **OpenAI-compatible proxy** (`/v1/chat/completions` with optional `context`), scan API, live dashboard, CLI (`promptshield scan | serve`).
- **Red-team benchmark** on jailbreak_llms, Tensor Trust, BIPIA and Alpaca: time and attack-type splits, detector-independent label cleaning, ablations, keyword baseline, six obfuscation attacks, worst-case end-to-end ASR, output-guard tests on real LLM outputs, latency; hand audit of false positives.
- Technical report (Markdown + PDF), charts, demo GIF, 38 tests, CI and benchmark workflows.

### Results (held-out test)
- User-side attacks caught 56.4 % (prompt extraction 89.2 %, hijack 82.8 %) vs 12.2 % for a keyword blocklist; audited false alarms ≈ 3.7 %.
- Indirect injections of unseen types caught 66.8 % at 1.7 % false alarms (blocklist: 0 %).
- No loss under base64 / leetspeak / zero-width / homoglyph / spacing / case attacks.
- End-to-end attack success 100 % → 36.7 %; prompt extraction 100 % → 0 %.
