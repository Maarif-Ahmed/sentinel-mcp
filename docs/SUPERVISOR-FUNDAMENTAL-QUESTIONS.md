# Sentinel MCP: Five Fundamental Supervisor Questions

This document prepares the team for the five most important questions a
supervisor or evaluator is likely to ask.

Each section contains:

- A short answer that can be spoken in under 30 seconds.
- A deeper technical answer.
- Likely follow-up questions.
- Important claims that must not be exaggerated.

---

## Question 1: What problem does Sentinel solve, and what is the main contribution?

### Short answer

Sentinel helps developers review web-application security findings without
leaving their AI coding client. It combines existing scanners with application
context, transparent risk ranking, local AI explanations, patch proposals, and
post-change verification. Its main contribution is not a new vulnerability
scanner or a new language model. Its contribution is connecting these parts
into a local, context-aware, human-controlled MCP workflow.

### The fundamental problem

Traditional security scanners often produce a flat list like this:

```text
High severity warning in services/database.py at line 42
```

That result does not immediately answer:

- Which web route can reach this file?
- Does the warning sit directly inside a route handler?
- Is authentication-like middleware declared on that route?
- Which warning should the developer inspect first?
- Can the warning be explained in simple language?
- Can a minimal patch be proposed safely?
- Did the warning disappear after the developer changed the code?

Sentinel adds those missing workflow steps.

### The complete contribution

```mermaid
flowchart LR
    A[Existing scanners] --> B[Common finding format]
    B --> C[Route and middleware context]
    C --> D[Transparent risk ranking]
    D --> E[Local AI explanation]
    E --> F[Human-reviewed patch proposal]
    F --> G[Syntax check and rescan]
```

Sentinel combines:

1. **Bandit** for Python security patterns.
2. **Trivy** for dependency vulnerabilities and possible secrets.
3. **Semgrep** for JavaScript and TypeScript application-code analysis.
4. A structural graph of routes, handlers, middleware, files, and imports.
5. A visible rule-based ranking formula.
6. One local 3B code model for explanations and uncommon fixes.
7. Deterministic and AI-assisted remediation proposals.
8. Temporary-copy validation and post-change rescanning.
9. SQLite auditing and static report generation.
10. MCP integration with an AI development client.

### Why MCP?

MCP is the connection layer between Sentinel and an AI client.

It allows the client to discover tools with typed descriptions such as:

- `scan_repository`
- `explain_finding`
- `propose_fix`
- `verify_proposal`
- `report`

The developer can ask naturally, “Scan this repository,” while the AI client
translates that request into a structured Sentinel tool call.

MCP does not perform security analysis. It is the standard interface used to
reach Sentinel's analysis functions.

### What is genuinely different?

The strongest differentiator is the connection between scanner evidence and
web-application structure:

```text
Finding → affected file → handler/import → route → middleware names → risk score
```

This makes Sentinel more than a wrapper that simply prints scanner output.

### Likely follow-up: “Did you build Bandit, Trivy, Semgrep, or Qwen?”

No. Those are existing tools and models. The project contribution is their
secure orchestration, normalization, context enrichment, ranking, local-AI
assistance, verification loop, evaluation, and MCP exposure.

### Do not claim

- Do not say Sentinel discovers every vulnerability.
- Do not say route context proves exploitability.
- Do not say Sentinel created a new foundation model.
- Do not describe it as an autonomous security engineer.

---

## Question 2: How does the system know which tool or scanner to call?

### Short answer

The connected AI client chooses the MCP tool by reading each tool's name,
description, and input schema. After a tool is selected, Sentinel uses normal
Python rules—not an LLM—to choose scanners and pipeline steps. For example,
Python files go to Bandit, JavaScript and TypeScript files go to Semgrep, and
dependency manifests trigger Trivy dependency analysis.

### There are two separate decisions

```mermaid
flowchart TD
    A[Developer request] --> B[AI client reads MCP tool descriptions]
    B --> C[AI client chooses a Sentinel tool]
    C --> D[Sentinel receives structured arguments]
    D --> E[Deterministic Python logic chooses internal components]
```

### Decision 1: The AI client chooses the MCP tool

Examples:

| Developer request | MCP tool normally selected |
|---|---|
| “Is Sentinel running?” | `ping` |
| “Scan this repository.” | `scan_repository` |
| “Explain finding 4.” | `explain_finding` |
| “Suggest a fix.” | `propose_fix` |
| “I applied it; check again.” | `verify_proposal` |
| “Generate a report.” | `report` |
| “Watch this project while I work.” | `watch_repository` |

The client makes this decision from the tool definitions registered in
`server.py`. Sentinel does not run an internal “tool-selection LLM.”

### Decision 2: Sentinel chooses internal components

Inside Sentinel, selection is explicit:

| Input or event | Internal action |
|---|---|
| Full repository scan | Try all configured scanners. |
| Requested scanner list | Run only the named scanners. |
| Unknown scanner name | Reject the request. |
| Changed `.py` file | Run incremental Bandit. |
| Changed `.js` or `.ts` file | Run incremental Semgrep. |
| Changed source file | Trivy can rescan it for secrets. |
| Changed dependency manifest | Refresh Trivy dependency findings. |
| Known exact fix pattern | Use deterministic Python patch logic. |
| Other fix request | Use the local 3B model. |
| Python verification | Parse with Python AST and run Bandit. |
| JavaScript verification | Use `node --check`; Semgrep verification is a future extension. |

### What happens when a scanner is missing?

- Sentinel reports the scanner as `unavailable`.
- If the user explicitly requested that scanner, the scan is incomplete.
- During watch mode, old findings from a failed or unavailable scanner are
  preserved. Sentinel does not silently remove them.

### Why deterministic selection is important

It is:

- Faster than asking an LLM.
- Reproducible.
- Easy to test.
- Easy to audit.
- Less likely to call an irrelevant or expensive component.

### Likely follow-up: “Can the user force a specific scanner?”

Yes. `scan_repository` accepts an optional scanner list containing `bandit`,
`trivy`, and/or `semgrep`.

### Likely follow-up: “What if the AI client chooses the wrong MCP tool?”

The server still validates tool arguments and state. For example, it rejects an
unknown finding ID, a finding from another repository, an invalid path, or an
unknown scanner name. The client chooses the tool, but Sentinel enforces the
operation's rules.

---

## Question 3: Are you using one LLM or multiple LLMs, and what exactly does the LLM do?

### Short answer

The production system uses one local model: `qwen2.5-coder:3b` through Ollama.
It explains findings and assists with uncommon patch proposals. Scanning,
route extraction, normalization, ranking, tool selection, diff validation,
syntax checking, and rescanning are deterministic and do not use an LLM.

### The single-model design

```mermaid
flowchart LR
    A[Explanation prompt] --> M[Qwen2.5-Coder 3B]
    B[Fix-description prompt] --> M
    C[OLD/NEW line prompt] --> M
    D[Full-diff fallback prompt] --> M
```

The task changes by changing the prompt and generation limits, not by loading
a different model.

### Why use one 3B model?

The target machine has:

- NVIDIA RTX 4050 Laptop GPU.
- 6 GB VRAM.
- 16 GB system RAM.

The quantized 3B model uses about 2 GB VRAM in the recorded Ollama benchmark.
It leaves useful headroom and avoids repeatedly loading and unloading several
models.

Recorded median explanation latency was approximately 3.5 seconds.

### What the LLM does

The LLM is used for:

1. Explaining a scanner finding in developer-friendly language.
2. Describing the smallest reasonable fix.
3. Producing an old line and replacement line for a single-line issue.
4. Producing a full unified diff when a simple replacement is not sufficient.

### What the LLM does not do

The LLM does not:

- Decide which MCP tool to call inside Sentinel.
- Run Bandit, Trivy, or Semgrep.
- Decide whether a repository path is allowed.
- Build the route graph.
- Calculate the normal risk score.
- Automatically edit the target repository.
- Declare a vulnerability definitely fixed.
- Grade its own patch confidence.

### Why are `sentinel-coder-v2` and `sentinel-coder-v3` present?

They are PEFT LoRA research adapters trained on security-fix examples. They are
not standalone Ollama models.

The comparison produced these production-prompt structural scores:

| Model | Structural score | Invented identifiers per patch |
|---|---:|---:|
| Base Qwen 3B | **1.00** | **1.5** |
| Sentinel Coder v2 | 0.85 | 5.7 |
| Sentinel Coder v3 | 0.95 | 7.9 |

The adapters often generated larger, unrelated changes and invented imports or
identifiers. Therefore, keeping the base model is an evidence-based choice,
not an unfinished integration.

### How is patch confidence calculated?

Confidence is based on deterministic evidence:

- Does it have a valid diff header?
- Does it contain a hunk?
- Are hunk lines structurally valid?
- Does it cover the finding's line?
- Does it target the exact expected file?
- Does it apply to the current file?
- Does the temporary patched file pass syntax checks?
- Does targeted Bandit rescanning stop reporting an equivalent finding?

The model is not asked to rate itself.

### Do not claim

- Do not say the 3B model understands the whole repository.
- Do not say fine-tuning improved the system; the experiment was negative.
- Do not describe an LLM-generated patch as verified solely because its diff
  syntax is valid.

---

## Question 4: What is the complete end-to-end flow of the system?

### Short answer

Sentinel validates the repository path, runs security scanners, normalizes and
deduplicates their results, connects findings to web routes, calculates a risk
score, and returns a ranked list. The developer may then request a local-AI
explanation or patch. Sentinel tests the patch in a temporary copy, the
developer applies it manually, and Sentinel performs syntax checking and a
scanner rescan.

### Complete flowchart

```mermaid
flowchart TD
    A[Developer asks AI client to scan] --> B[Client calls scan_repository]
    B --> C[Validate absolute repository path]
    C --> D[Run Bandit, Trivy, and optional Semgrep]
    D --> E[Convert results to SecurityFinding]
    E --> F[Reject unsafe paths and merge duplicates]
    F --> G[Build route, middleware, handler, and import graph]
    G --> H[Attach ContextAnnotation]
    H --> I[Calculate RiskAssessment]
    I --> J[Sort highest score first]
    J --> K[Cache findings and write audit event]
    K --> L[Return findings]
    L --> M{Developer's next request}
    M -->|Explain| N[Local 3B explanation]
    M -->|Fix| O[Deterministic or AI-assisted patch]
    O --> P[Apply patch only in temporary copy]
    P --> Q[Syntax check and targeted rescan]
    Q --> R[Return proposal and validation evidence]
    R --> S[Developer reviews and applies manually]
    S --> T[verify_proposal]
    T --> U[Syntax check and scanner rescan]
    U --> V[still_detected, undetected_by_rescan, syntax_error, or inconclusive]
```

### Important data objects

#### `RawFinding`

The scanner's original result converted into a basic internal shape.

#### `SecurityFinding`

The common, normalized finding used by the rest of Sentinel. It includes:

- Scanner and rule.
- File and line numbers.
- Severity and confidence.
- CWE when available.
- Message and small snippet.
- Stable identity and scanner corroboration.

#### `ContextAnnotation`

Structural application information:

- Route path.
- HTTP methods.
- Middleware names.
- Attribution confidence: `handler`, `file`, or `unknown`.

#### `RiskAssessment`

The score, ranked severity, applied feature weights, and human-readable reasons.

#### `RemediationProposal`

The proposed diff, generation method, confidence, preflight results, and the
mandatory `requires_developer_action=True` flag.

#### `VerificationResult`

The syntax and rescan outcome after the developer changes the repository.

### How context attribution works

```text
Route → handler → file → imported helper file → finding
```

Sentinel prefers direct line-level handler attribution. If that is unavailable,
it may return file/import-level attribution. If no route can be connected, the
context is unknown.

### Current context limitation

Inline JavaScript arrow-function routes are detected, but their handler line
ranges are not always recorded. In that case, several findings in one file can
fall back to one file-level route. The scanner findings remain valid, but the
exact route label may be imprecise.

This limitation was observed during the Semgrep before/after test and should
be stated honestly.

### How watch mode differs

The first watch scan is complete. Later saves use incremental scans:

- Bandit for changed Python files.
- Semgrep for changed JavaScript and TypeScript files.
- Trivy for changed source or dependency manifests.
- Context is rebuilt and results are merged with the previous scan.

Rapid saves are grouped with a three-second debounce.

---

## Question 5: How do you know the system works, and what are its limitations?

### Short answer

We evaluate Sentinel with automated tests, intentionally vulnerable fixtures,
annotated scanner findings, before/after scanner comparisons, patch
verification tests, model comparisons, and latency/VRAM benchmarks. The system
improves detection and prioritization, but it does not prove exploitability or
complete remediation. Its main limitations are scanner recall, small ranking
datasets, within-file Semgrep CE analysis, and imperfect route attribution for
some JavaScript handler styles.

### Automated testing

The current non-Trivy regression run produced:

```text
141 passed
2 skipped
9 Trivy-specific tests deselected in the restricted test environment
```

Tests cover:

- Path confinement.
- Scanner parsing.
- Finding normalization and deduplication.
- Route and middleware extraction.
- Ranking behavior.
- LLM error handling.
- Patch construction.
- Temporary-copy validation.
- Syntax checking.
- Audit persistence.
- Report generation.
- Repository-bound IDs.
- Incremental scanner behavior.
- Semgrep adapter behavior.

### Semgrep before/after evidence

The same intentionally vulnerable JavaScript fixture was scanned with both
configurations:

| Configuration | Findings |
|---|---:|
| Previous Bandit + Trivy system | 0 |
| Current system with Semgrep | 6 |

The new findings were:

- Command injection — CWE-78.
- SQL injection — CWE-89.
- Path traversal — CWE-22.
- Dynamic code execution — CWE-94.
- Open redirect — CWE-601.
- Weak hashing — CWE-327.

This demonstrates improved JavaScript application-code coverage. It does not
measure total recall across all possible JavaScript vulnerabilities.

### Model evaluation

The base model was compared with both trained adapters across five
vulnerability classes and two prompt formats. The base model produced the most
usable output and the fewest invented identifiers, so Sentinel did not adopt a
worse model simply because it was custom-trained.

### Ranking evaluation

The project includes:

- Severity-only ranking.
- Transparent rule-based ranking.
- Logistic Regression and Random Forest experiments.
- Context-feature ablation.
- Precision@K and AUC-oriented evaluation.
- Independent annotation and Cohen's kappa support.

The annotated dataset is small, so results must not be generalized to every
application.

### Verification evaluation

Sentinel distinguishes:

- A correct patch that removes the scanner finding.
- A change that leaves an equivalent finding.
- A syntax-breaking change.
- A rescan that could not run.

It uses a line-independent fingerprint so moving a warning to another line
does not incorrectly count as a fix.

### Security controls

| Risk | Control |
|---|---|
| Reading arbitrary locations | Resolved paths must remain under allowed roots. |
| Executing project code | Source is parsed, not imported or evaluated. |
| Scanner-output injection | Output is parsed as JSON. |
| Secret leakage | Trivy secret values are deliberately omitted. |
| Prompt injection from code | Snippets are marked as untrusted input. |
| Unsafe automatic editing | Patches are never applied to the target repository. |
| Cross-repository ID misuse | Findings and proposals are bound to their repository. |
| False clean result after scanner failure | Incremental mode retains prior findings. |
| Model hallucination | Deterministic diff, application, syntax, and rescan checks. |

### Fundamental limitations

1. **Scanner-limited recall:** Sentinel only finds what its scanners and rules
   can detect.
2. **No exploit proof:** Structural reachability is not runtime exploitability.
3. **Semgrep CE scope:** Local CE taint tracking is mainly within a file; it is
   not complete cross-file taint analysis.
4. **Context imprecision:** Some inline JavaScript handlers lack line ranges.
5. **Small ranking dataset:** Machine-learning results are indicative, not
   universal.
6. **LLM limitations:** A 3B model can still propose incorrect or incomplete
   changes.
7. **Verification meaning:** “Undetected by rescan” does not prove the weakness
   is fixed.
8. **Temporary state:** Findings, proposals, and watchers are lost when the MCP
   server restarts; audit events and reports persist.
9. **External dependencies:** Bandit, Trivy, Semgrep, Node, and Ollama must be
   correctly installed for their features to work.
10. **Language scope:** The strongest coverage is currently Python and
    JavaScript/TypeScript web applications.

### The correct final claim

Sentinel is a local, context-aware security assistance system that improves the
developer workflow around existing scanners. It prioritizes evidence, explains
findings, proposes reviewable changes, and checks scanner outcomes. It supports
human security review; it does not replace it.

---

## One-Minute Summary to Memorize

> Sentinel is a local MCP security assistant for web repositories. The AI
> client chooses one of Sentinel's typed tools, while deterministic Python logic
> chooses internal scanners and pipeline stages. Bandit covers Python, Trivy
> covers dependencies and secrets, and Semgrep covers JavaScript and TypeScript
> application code. Sentinel normalizes their findings, connects them to routes
> and middleware, ranks them with a transparent formula, and uses one local
> Qwen2.5-Coder 3B model only for explanations and uncommon patch generation.
> Patches are tested in a temporary copy and are never applied automatically.
> After manual application, Sentinel performs syntax checks and rescans. The
> system improves triage and developer understanding, but it does not claim
> complete vulnerability detection, exploit proof, or automatic remediation.

## Five Answers in One Line Each

1. **What is it?** A local MCP workflow that adds context, ranking, explanation,
   remediation assistance, and verification around security scanners.
2. **How are tools selected?** The AI client selects the MCP tool; deterministic
   Python logic selects internal scanners and stages.
3. **How many LLMs?** One production LLM: local Qwen2.5-Coder 3B.
4. **What is the flow?** Scan → normalize → contextualize → rank → explain or
   propose → temporary validation → human application → verify.
5. **How do we trust it?** Tests, fixtures, annotations, comparisons, transparent
   scoring, strict safety boundaries, and honest limitations.
