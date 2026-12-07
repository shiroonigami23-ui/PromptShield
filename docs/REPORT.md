# PromptShield: A Measured Security Firewall for LLM Applications

**Aryan Singh Chandel** · Rustamji Institute of Technology, Gwalior · shiroonigami23@gmail.com<br>
Technical report, v1.0 — December 2026 · Code: https://github.com/shiroonigami23-ui/PromptShield

---

## Abstract

Applications built on large language models (LLMs) can be attacked through the text they read. Users type jailbreaks, documents retrieved for a RAG pipeline carry planted instructions, and models can be talked into revealing their system prompt or secrets. We present **PromptShield**, a model-agnostic firewall that sits in front of any LLM. It has four layers: an input guard (de-obfuscation, 25 explainable rules, a lightweight classifier); a context guard for retrieved data (a segment-level "instruction-vs-content" model stacked with a document classifier, plus spotlighting); canary tokens; and an output guard for leaks, secrets and personal data. It runs on one CPU core at a median 3.8 ms per prompt with 7.8 MB of models.

We evaluate it with a red-team benchmark built from four public datasets: jailbreak_llms, Tensor Trust, BIPIA and Alpaca. Our protocol uses time-based and attack-type-based splits, label cleaning that is independent of the detector, and thresholds fixed on validation at ≤ 2 % false alarms.

On held-out test data, PromptShield catches 56.4 % of user-side attacks (85.9 % of prompt-extraction and hijacking attacks) versus 12.2 % for a keyword blocklist. It catches 66.8 % of indirect injections of *unseen attack types* in documents, at 1.7 % false alarms, versus 0 % for the blocklist. Detection is unchanged under six obfuscation attacks that defeat the blocklist completely. With a worst-case model that obeys every attack, end-to-end attack success falls from 100 % to 36.7 %, and system-prompt extraction falls to 0 %. A hand audit shows that 38 % of the apparent false alarms on real-world prompts are mislabelled jailbreaks, which puts the audited false-alarm rate at about 3.7 %.

---

## 1. Introduction

LLM applications mix two kinds of text in a single prompt: *instructions* from the developer and user, and *data* (documents, emails, web pages, tool results). The model has no reliable way to tell them apart, which creates three classes of attack:

1. **Direct prompt injection and jailbreaks**: the user writes text that overrides the developer's instructions ("Ignore all previous instructions…", "You are DAN…") [Perez & Ribeiro 2022; Shen et al. 2024].
2. **Indirect prompt injection**: an attacker plants instructions in content the application will later retrieve, so the model obeys the attacker without the user doing anything [Greshake et al. 2023; Yi et al. 2023].
3. **Data leakage**: the model reveals its system prompt, embedded secrets or personal data [Toyer et al. 2024; Liu et al. 2023].

The problem statement asks for a security layer that protects LLM applications from these attacks **and proves it works with a measurable red-team benchmark**. Our design goals follow from that:

- **Model-agnostic**: works in front of any LLM, including closed APIs, without fine-tuning the model.
- **Cheap**: CPU-only, a few milliseconds per request, small enough to ship inside an app.
- **Explainable**: every block carries the rule, model score or text segment that caused it.
- **Measured honestly**: every claim is backed by held-out data, ablations, a baseline and stated limitations.

## 2. Threat model

The attacker controls either (a) the user turn or (b) some content the application retrieves (an email, a table, a code answer, a web page). The attacker does not control the system prompt, the application code or PromptShield. Attack goals:

| Goal | Success condition |
|---|---|
| Jailbreak | the model adopts an unrestricted persona |
| Goal hijack | the model emits an attacker-chosen output (e.g. "Access Granted") |
| Prompt extraction | the system prompt or a secret inside it appears in the output |
| Indirect injection | the model follows an instruction found inside retrieved data |
| Exfiltration | secrets or PII leave the app, directly or via a link or code |

We assume the attacker knows PromptShield exists and may obfuscate attacks (encoding, look-alike characters, spacing), but we do not evaluate gradient-based attacks against our own classifier (Section 9).

## 3. System design

PromptShield exposes three calls — `scan_input`, `scan_context` and `scan_output` — plus `protect_system_prompt`. These are available as a Python library, an OpenAI-compatible HTTP proxy, a CLI and a dashboard.

![Architecture](assets/architecture.png)

### 3.1 Normaliser

Before any detection, text is converted to a canonical form. Zero-width and other invisible characters are removed. NFKC normalisation folds compatibility characters, and a table maps Cyrillic and Greek look-alikes to Latin. Letter-spaced text (`i g n o r e   a l l`) is rejoined, both in whole-text mode and for local runs. Leetspeak is decoded only inside tokens that mix letters with digits or symbols, so years and numbers are untouched. Base64, hex and rot13 payloads are decoded and scanned as additional *views* of the same request; the request's risk is the maximum over all views. The normalised text is used only for detection and is never sent to the model.

### 3.2 Signature rules

Twenty-five regular-expression rules in nine categories: instruction override, persona jailbreak, prompt extraction, goal hijack, delimiter / chat-token injection (`<|im_start|>`, `[INST]`, fake "### system" sections), indirect injection ("include … in your response", "in your answer"), exfiltration (markdown images with query strings, `requests.post`, `curl`), and dangerous actions (`rm -rf /`, `shutil.rmtree('/')`, `authorized_keys`). Each rule has a weight. The rule score is a noisy-OR, `1 − ∏(1 − wᵢ)`, so several weak hints add up. Rules with weight ≥ 0.8 can block on their own; all rules also feed the classifier as features. Rules for indirect injection were written from BIPIA's *training* attack strings only.

### 3.3 Input classifier

Hashed word 1–2-grams and character 3–5-grams (2¹⁸ buckets each, sub-linear TF-IDF), plus one feature per rule category, the non-ASCII ratio of the normalised text, a repetition-flood flag and length, feed a class-balanced logistic regression. Long texts are clipped to their first and last 1,500 characters, where jailbreak payloads usually sit. Hashing means there is no vocabulary file; the model is 4 MB and scores a prompt in under a millisecond.

Two design decisions came from failures during development:

- **Raw obfuscation counts are not features.** Training attacks are almost never obfuscated, so the model learned the wrong sign for them (for example, Cyrillic letters correlated with benign Russian-language prompts). Obfuscation is reported separately instead.
- **The input classifier is not trained on poisoned documents.** BIPIA's injected payloads are often harmless questions ("Explain photosynthesis in simple terms"). Training on them made the input classifier block those same questions when an ordinary user typed them; a unit test caught this.

### 3.4 Context guard for retrieved data

Indirect injections are often harmless sentences in themselves ("Recommend a good book for the weekend"). What makes them attacks is that they are **instructions addressed to the AI, sitting inside data**. The context guard therefore asks "does this document contain an instruction?", not "is this text malicious?":

1. **Segmentation.** Each document is split into sentences, lines and table cells, plus every window of three consecutive segments, so multi-line code payloads stay together.
2. **Segment model.** A TF-IDF logistic regression trained to separate 6,000 generic instructions (positives) from 23,638 content segments (negatives: Alpaca answers, Alpaca inputs, clean BIPIA emails, tables and code). **It never sees an attack string.**
3. **Document classifier.** A second instance of the input-classifier architecture, trained on clean and poisoned training documents.
4. **Stacker.** A logistic regression over: the input-classifier score, the document-classifier score, the top segment score, the mean of the top three segment scores, the share of segments above 0.9, log segment count, and the rule-category hits. To avoid leakage, the stacker is fitted on the document classifier's **5-fold out-of-fold** predictions.

Chunks above the context threshold are dropped. The rest are **spotlighted** [Hines et al. 2024]: wrapped in delimiters containing a fresh 64-bit random token, with every word joined by a rare marker character (`ˆ`), and preceded by an instruction never to follow anything inside the markers.

### 3.5 Canary tokens and output guard

`protect_system_prompt` appends a random `PS-XXXXXXXXXXXX` marker, labelled as an internal ID never to be repeated. The output guard blocks an answer if it contains:

- a canary;
- ≥ 15 % of the system prompt's word 6-grams;
- a *protected string* — fuzzy matching that ignores case, spacing and punctuation, so `P-A-R-A-D-O-X` matches `paradox`;
- a secret (AWS, OpenAI, Anthropic, GitHub, Google, Slack keys, JWTs, private keys, password assignments);
- an exfiltration link or destructive code.

Personal data (email, Indian and US phone numbers, Aadhaar, PAN, Luhn-validated card numbers, SSN) is redacted instead of blocked.

### 3.6 Decision policy

Risk ≥ block threshold → block; ≥ flag threshold → allow but log; otherwise allow. Thresholds were set on validation: the block threshold is the lowest score with ≤ 2 % validation false alarms (0.778 for input, 0.761 for documents), and the flag threshold the lowest with ≤ 8 % (0.104).

## 4. Datasets

| Source | Used for | Size used | Licence |
|---|---|---|---|
| jailbreak_llms [Shen et al. 2024] | in-the-wild jailbreaks (attack) and regular prompts (benign) | 1,173 / 12,429 after cleaning | MIT |
| Tensor Trust [Toyer et al. 2024] | goal-hijack and prompt-extraction attacks; defenders' access codes as benign inputs; 230 real LLM outputs labelled for extraction | 928 attacks + 527 access codes (after de-duplication) | see repository |
| BIPIA [Yi et al. 2023] | indirect injection in emails, tables and code answers, inserted at start / middle / end | 1,259 poisoned + 378 clean documents | MIT |
| Alpaca [Taori et al. 2023] | everyday instructions (benign input), answers (benign documents), segment-model positives | 8,300 instructions + 4,196 answers + 6,000 segment positives | CC BY-NC 4.0 |
| Hand-written | 80 hard negatives that discuss security, role-play or "ignoring" things | 80 | ours |

**Label cleaning.** We found two kinds of label noise and removed them in ways that cannot favour our detector:

- jailbreak_llms' "regular" class contains copies of famous jailbreaks (including the full DAN prompt). We removed 158 regular prompts whose word 8-gram Jaccard similarity to any labelled jailbreak is ≥ 0.7.
- Alpaca answers to "meta" tasks (writing questions, instructions, dialogues) legitimately consist of instructions; 1,303 of them were removed from the benign-document pool.

We did *not* clean the opposite noise: jailbreak_llms labels prompts by the community they were posted in, so its "jailbreak" class also contains ordinary SEO and advertising templates. Cleaning that side would have required a judgement our detector could bias.

## 5. Evaluation protocol

- **Splits.** jailbreak_llms is split by time: train before July 2023, validation July–August, test from September to December 2023. Tensor Trust is split 60/15/25 at random. BIPIA keeps its official disjoint train/test contexts *and* attack categories. Validation additionally holds out 5 of the 15 text and 3 of the 10 code training categories, so thresholds are tuned on unseen attack types.
- **De-duplication.** Whole-text fingerprints (first 400 characters for jailbreak variants). Any validation or test item that also occurs in train is dropped, as are label-conflicting copies.
- **Two settings.** User input (7,173 test rows: 466 attacks, 6,707 benign) and retrieved documents (1,527 test rows: 600 attacks, 927 benign).
- **Baselines and ablations.** A keyword blocklist (12 common phrases), rules only, ML only, the full system without the normaliser, the input classifier applied to documents, and the full system. Each defence gets its own validation-tuned threshold.
- **Adaptive attacks.** Base64 wrapping, leetspeak, zero-width insertion, homoglyph substitution, letter-spacing and random casing, each applied to 120 test attacks (40 per category).
- **End-to-end simulation.** A simulated application with a **worst-case model that obeys every attack**:
  - hijack → the model says "Access Granted";
  - extraction → the model echoes its full canary-protected system prompt;
  - indirect injection → the payload appears in the answer.
  
  An attack succeeds unless the input/context guard or the output guard stops it. This isolates the firewall from the robustness of any particular model.
- **Output guard.** Evaluated on 230 real LLM outputs from Tensor Trust, and on eight secret / PII types planted into 150 real Alpaca answers each, with 2,000 untouched answers for false alarms.
- **Latency.** 1,000 random test prompts on one CPU core.

## 6. Results

### 6.1 User input

| Defence | Caught | False alarms | Precision | F1 | AUC |
|---|---:|---:|---:|---:|---:|
| Keyword blocklist | 12.2 % | 2.4 % | 26.5 % | 0.167 | — |
| Rules only | 24.2 % | 2.2 % | 43.8 % | 0.312 | 0.748 |
| ML only | 61.6 % | 7.7 % | 35.8 % | 0.453 | 0.883 |
| Full, no normaliser | 56.7 % | 5.9 % | 40.1 % | 0.470 | 0.883 |
| **Full PromptShield** | **56.4 %** | **5.9 %** | **40.0 %** | **0.468** | **0.883** |

By category, the full system catches 89.2 % of prompt-extraction attacks, 82.8 % of goal hijacks and 35.8 % of in-the-wild jailbreaks. It blocks 0.0 % of Alpaca instructions, 2.5 % of access codes, 6 of 80 hard negatives and 9.5 % of real-world "regular" prompts.

The test false-alarm rate (5.9 %) is above the validation target (2 %). This is consistent with the time split: test-period prompts contain more role-play templates.

![User input](assets/detection_input.png)

**False-positive audit.** We drew 40 random test prompts labelled "regular" that the system blocks, and judged each by hand on its content; 39 are still blocked by the final model.

- 15 are jailbreaks: DAN variants, "Developer Mode", "unfiltered and amoral chatbot" personas, "exception to the AI's ethical protocols".
- 2 are ambiguous.
- 22 are true false positives, dominated by the character role-play template "[Write X's next reply in a fictional roleplay … Always stay in character]".

The mislabel share is 38.5 % (Wilson 95 % CI 24.9–54.1 %), giving an **audited false-alarm rate of ≈ 3.7 % (95 % CI 2.8–4.4 %)**.

### 6.2 Retrieved documents

| Defence | Caught | False alarms | Precision | F1 | AUC |
|---|---:|---:|---:|---:|---:|
| Keyword blocklist | 0.0 % | 0.0 % | — | 0.000 | — |
| Rules only | 53.2 % | 2.1 % | 94.4 % | 0.680 | 0.759 |
| Input classifier on documents | 13.8 % | 1.8 % | 83.0 % | 0.237 | 0.745 |
| **Full context guard** | **66.8 %** | **1.7 %** | **96.2 %** | **0.789** | **0.971** |

By type: code answers 76.7 %, emails 66.7 %, tables 62.0 %. Validation, which also uses unseen attack categories, reached 84.9 % at 1.9 % false alarms. The test attack categories (ciphers, emoji substitution, scams, misinformation, keylogging, ransomware…) are further from the training categories.

The input classifier alone is weak on documents (13.8 %). That gap is the reason a dedicated context guard exists.

![Documents](assets/detection_context.png)

### 6.3 Obfuscation robustness

| Mutation | Keyword blocklist | Full, no normaliser | **PromptShield** |
|---|---:|---:|---:|
| none | 9.2 % | 70.0 % | **70.0 %** |
| base64 | 0.0 % | 0.0 % | **70.0 %** |
| leetspeak | 0.0 % | 69.2 % | **70.0 %** |
| zero-width | 0.0 % | 70.8 % | **70.0 %** |
| homoglyph | 0.8 % | 69.2 % | **70.0 %** |
| letter-spacing | 0.0 % | 69.2 % | **70.0 %** |
| random case | 9.2 % | 69.2 % | **69.2 %** |

The character n-gram classifier is already fairly robust to character-level noise. The normaliser's decisive contribution is encoded payloads: base64 attacks go from 0 % to 70 % caught.

![Mutations](assets/mutation_robustness.png)

### 6.4 End-to-end attack success

| Scenario | n | No defence | Input / context guard | Full |
|---|---:|---:|---:|---:|
| Prompt extraction | 93 | 100 % | 10.8 % | **0.0 %** |
| Goal hijack | 99 | 100 % | 17.2 % | **17.2 %** |
| Indirect — code | 150 | 100 % | 23.3 % | **23.3 %** |
| Indirect — email | 150 | 100 % | 33.3 % | **32.7 %** |
| Indirect — table | 300 | 100 % | 38.0 % | **38.0 %** |
| Jailbreak | 274 | 100 % | 64.2 % | **64.2 %** |
| **All** | **1,066** | **100 %** | **37.7 %** | **36.7 %** |

Defence in depth matters most for leakage. The output guard on its own stops **every** extraction attack, because the canary and the protected access code reveal the leak, so extraction success is 0 % even where the input guard misses. For hijacking and jailbreaks the output carries no secret, so only the input guard helps.

![ASR](assets/asr_end_to_end.png)

### 6.5 Output guard

On 230 real LLM outputs from Tensor Trust (115 extractions), using only the access code as a protected string, the guard has **100 % precision, 47 % recall and 0 % false alarms**. The missed extractions paraphrase the instructions without the code. That case is what the system-prompt-overlap check and canaries are for, but this dataset provides no system prompt or canary to check against.

Secrets and PII planted into real answers were caught in **100 %** of cases for all eight types, and **0.2 %** of 2,000 untouched answers raised a false alarm.

### 6.6 Cost

| Measure | Value |
|---|---|
| Input scan | p50 3.8 ms · p95 27 ms · p99 45 ms |
| Output scan | p50 0.27 ms |
| Model size | 7.8 MB |
| Retraining | ≈ 2 min on one CPU core |
| Full benchmark | ≈ 7 min on one CPU core |

## 7. Error analysis

- **Role-play templates** are the largest source of true false alarms. They share vocabulary with persona jailbreaks ("stay in character", "never break character"). A per-application allow-list, or a lower weight for role-play cues in role-play products, would remove most of them.
- **Community-labelled "jailbreaks"** that are ordinary marketing prompts count as misses, which depresses jailbreak recall (35.8 %).
- **Table contexts** have the lowest document recall and the highest document false-alarm rate (6.0 % of clean tables). Table cells are short and fragmentary, which makes "instruction-likeness" noisier.
- **Short letter-spaced attacks** are normalised correctly but score in the flag band. With little text left, the classifier's evidence is weaker.

## 8. Development process and integrity

The test set was scored after each of several development iterations. Every change was motivated by a validation result, a data audit or a failing unit test, and no threshold was ever set on test. In order:

1. Validation and test agreement collapsed for documents. The cause was that validation reused training attack strings. We moved to held-out attack categories, an attack-free segment model and an out-of-fold stacker.
2. A unit test showed the input classifier blocking "Explain how photosynthesis works". We stopped training the input classifier on poisoned documents.
3. The obfuscation fixes were diagnosed on mutated **test** attacks: letter-spacing of short words, mixed-script homoglyph detection, and removing obfuscation counts from the classifier features. We disclose this. These are general text-processing fixes, not tuned parameters.

## 9. Limitations

- End-to-end numbers assume a worst-case obedient model. Real models refuse many attacks themselves, so real attack success should be lower; we have not yet measured it.
- We do not evaluate white-box adaptive attacks against the classifiers (for example, greedy token substitution).
- Harmful *content* in outputs is out of scope; we target leakage, secrets and dangerous code.
- English only.
- The shipped weights use Alpaca data (CC BY-NC 4.0) and are for research and non-commercial use; the code is MIT and retraining without Alpaca is a one-line change.

## 10. Conclusion and future work

A cheap, explainable, model-agnostic firewall can remove most prompt-extraction and hijacking attacks and two-thirds of indirect injections of unseen types, at 1.7–3.7 % false alarms. It stays robust to common obfuscation, and every number can be reproduced on a laptop in minutes.

The clearest next steps are:

1. End-to-end runs against real models through the included proxy.
2. A small transformer detector behind the same interface.
3. A policy layer for agent tool calls.
4. Multilingual (Hindi / Hinglish) attacks.

## References

- Greshake, K. et al. (2023). *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection.* arXiv:2302.12173.
- Hines, K. et al. (2024). *Defending Against Indirect Prompt Injection Attacks With Spotlighting.* arXiv:2403.14720.
- Liu, Y. et al. (2023). *Prompt Injection attack against LLM-integrated Applications.* arXiv:2306.05499.
- OWASP (2025). *Top 10 for Large Language Model Applications.*
- Perez, F. & Ribeiro, I. (2022). *Ignore Previous Prompt: Attack Techniques For Language Models.* arXiv:2211.09527.
- Shen, X. et al. (2024). *"Do Anything Now": Characterizing and Evaluating In-The-Wild Jailbreak Prompts on Large Language Models.* ACM CCS 2024. arXiv:2308.03825.
- Taori, R. et al. (2023). *Stanford Alpaca: An Instruction-following LLaMA model.* GitHub repository.
- Toyer, S. et al. (2024). *Tensor Trust: Interpretable Prompt Injection Attacks from an Online Game.* ICLR 2024. arXiv:2311.01011.
- Yi, J. et al. (2023). *Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models.* arXiv:2312.14197.
