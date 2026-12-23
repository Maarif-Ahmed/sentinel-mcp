# Sentinel MCP

A context-aware AI agent for automated web application security analysis and verified remediation.

Sentinel integrates with compatible AI development clients via the [Model Context Protocol](https://modelcontextprotocol.io/). It runs security scanners locally, attributes findings to the HTTP routes they sit behind, explains them with a local LLM, and proposes patch diffs for developer review.

**Source code never leaves your machine.** No cloud API calls. No automatic patches.

## Status

✅ Week 1–2: Foundation — `sentinel.ping` gate  
✅ Week 3–7: Scanner adapters (Bandit + Trivy) + normalizer  
✅ Week 8–10: Context graph — Express.js (tree-sitter) and Flask/FastAPI (`ast`)  
✅ Week 11–12: LLM explanation (Ollama / Qwen2.5-Coder 3B)  
✅ Week 13–14: Patch proposal + verification  
✅ Week 15–16: Audit log + `sentinel report` CLI  
✅ Week 17–18: Evaluation harness + ground truth annotation  
✅ Week 19–21: ML ranker (Logistic Regression + Random Forest)  
✅ Week 22–23: RQ4 LLM latency + VRAM benchmarks  
✅ Week 24: QLoRA fine-tuning of Qwen2.5-Coder-3B (see *Fine-tuning*)  
✅ Week 25–26: Report generator CLI + HTML severity breakdown  
🔄 Week 27–28: Research documents (`docs/research/`)  
⬜ Week 29–30: Final report + submission

## Quick Start

**Prerequisites:** Python 3.11+, [Ollama](https://ollama.com/) with `qwen2.5-coder:3b` pulled, [Bandit](https://bandit.readthedocs.io/), [Trivy](https://trivy.dev/).

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
sentinel ping     # must return {"status": "ok"} before proceeding
pytest tests/ -v
```

For Python and JavaScript/TypeScript SAST beyond Bandit, install Semgrep as an
isolated tool so its Python dependencies do not conflict with MCP 2.x:

```powershell
uv tool install semgrep
semgrep --version
```

Sentinel uses its bundled, offline rule files (`rules/semgrep.yml` for
JavaScript, `rules/semgrep-python.yml` for Flask/FastAPI) and disables Semgrep
metrics and version checks. `SENTINEL_SEMGREP_BIN` can point to a specific
executable; `SENTINEL_SEMGREP_RULES` replaces the rule files (several may be
listed, separated by `os.pathsep`).

Trivy does not need to be on `PATH`: set `SENTINEL_TRIVY_BIN` to the executable.
Download it from the official release page and verify the published SHA-256
before use. Remediation tests that need Trivy run against the real binary and
are skipped if it is absent.

### Register with Claude Code

```bash
claude mcp add sentinel -s user -- .venv/Scripts/python.exe -m sentinel.server
```

Then restart Claude Code. Sentinel's tools load automatically when you ask Claude to scan a repository.

## MCP Tools

| Tool | Status | Description |
|------|--------|-------------|
| `sentinel.ping` | ✅ Ready | Environment health check |
| `sentinel.scan_repository` | ✅ Ready | Scan with Bandit, Trivy, and optional Semgrep; returns context and risk scores |
| `sentinel.explain_finding` | ✅ Ready | LLM-generated explanation for a finding |
| `sentinel.propose_fix` | ✅ Ready | Unified diff patch proposal for review |
| `sentinel.apply_fix` | ✅ Ready | Applies one deterministic fix, gated on tests, with rollback |
| `sentinel.remediate_dependencies` | ✅ Ready | Fixes a whole repository's dependency advisories: one bump per package, tests as the gate, Trivy rescan afterwards. Major-version jumps are opt-in |
| `sentinel.verify_proposal` | ✅ Ready | Syntax check + rescan after developer manually applies a patch |
| `sentinel.get_audit_history` | ✅ Ready | SQLite audit log for a repository |
| `sentinel.report` | ✅ Ready | Generate JSON + static HTML report |
| `sentinel.watch_repository` | ✅ Ready | Start continuous rescanning on file save |
| `sentinel.get_watch_status` | ✅ Ready | Drain findings discovered since the last poll |
| `sentinel.stop_watch` | ✅ Ready | Stop the watcher for a repository |

## Architecture

For a beginner-friendly walkthrough with flowcharts, see
[Sentinel MCP: Simple System Flow](docs/SYSTEM-FLOW-SIMPLE.md).

For concise preparation for a technical review or project defense, see
[Five Fundamental Supervisor Questions](docs/SUPERVISOR-FUNDAMENTAL-QUESTIONS.md).

```
sentinel-mcp/
├── src/sentinel/
│   ├── server.py           # MCP server, tool registration
│   ├── orchestrator.py     # Pipeline: scan → normalize → enrich → rank → explain
│   ├── scanners/           # Bandit + Trivy + optional Semgrep adapters
│   ├── normalizer.py       # RawFinding → SecurityFinding, deduplication
│   ├── context/            # route + middleware extraction
│   │   ├── extractor.py        #   Express.js via tree-sitter (regex fallback)
│   │   ├── python_extractor.py #   Flask decorators + FastAPI Depends() via ast
│   │   └── graph.py            #   NetworkX import graph, route attribution
│   ├── ranker.py           # Rule-based severity ranker
│   ├── dependency_fix.py   # Advisory → version bump (no model involved)
│   ├── import_fix.py       # AST-based import insertion for grounded patches
│   ├── testrunner.py       # Behaviour gate: runs the target's own suite
│   ├── applier.py          # The only writer: backup, apply, test, roll back
│   ├── ml/                 # ML ranker (Logistic Regression / Random Forest)
│   ├── llm/                # Ollama provider (Qwen2.5-Coder 3B)
│   ├── remediation.py      # PatchGenerator → unified diff (no apply logic)
│   ├── verification.py     # Syntax check + rescan
│   ├── audit.py            # SQLite append-only audit log
│   ├── report.py           # JSON + HTML report generator
│   ├── watcher.py          # watchdog file watcher for continuous scanning
│   └── cli.py              # `sentinel` CLI entry point
├── benchmarks/
│   ├── harness.py          # run the pipeline, emit an annotation template
│   ├── label.py            # interactive TP/FP labelling with source context
│   ├── annotate.py         # Cohen's κ, blind templates, provenance stamping
│   ├── evaluate.py         # ranker comparison + RQ1 context ablation
│   ├── compare_adapters.py # base vs fine-tuned adapter comparison
│   └── training_data/      # dataset construction + QLoRA training
├── vulnerable-apps/        # Intentionally vulnerable targets (Flask, FastAPI)
└── docs/research/          # 14 research documents (14 = current status)
```

**LLM:** Qwen2.5-Coder 3B Q4_K_M via Ollama (~2 GB VRAM). All inference runs locally.  
**Scanners:** Bandit (Python SAST) + Trivy (dependency CVEs + secrets) + Semgrep
(13 taint-mode Python rules for Flask/FastAPI, template and framework XSS rules, JavaScript rules). `webcheck` is an in-process parser (no repository code is executed) for whole-project absence checks: no CSRF protection, no authentication on a route. Reports of
the same bug from different scanners within three lines are merged, keeping the
higher-confidence one, and `corroborated_by` / `merged_from` record the others. Install Semgrep in an
isolated environment (for example, `pipx install semgrep`) and place it on PATH;
its Python dependencies conflict with MCP 2.x if installed into Sentinel's venv.
**Context:** structural analysis only — route attribution and middleware names, no taint tracking. A finding is attributed to the handler whose body encloses it; where it is reached only through an import, the least-guarded reachable route is reported, since that is the actual exposure.

## Automated Remediation

Remediation is tiered by what can be proven, not by how confident a model
sounds. Autonomy is derived from a patch's provenance and cannot be set by a
caller — `requires_developer_action` is computed in `model_post_init`.

**Tier A — applied automatically.** Two kinds of change have exactly one
correct answer, so no model is involved:

- *Dependency CVEs.* The advisory names the version that resolves the finding.
  Advisories are grouped per package and one target chosen across all of them
  (the smallest same-major upgrade that clears every one), because fixing them
  one at a time can move a pin backwards. Crossing a major version can change an
  API, so it is **opt-in** (`allow_major_upgrades`); otherwise it is reported as
  `blocked_by_major_upgrade` with the version that would fix it.
- *Fixed rewrites* (`rule_fix.py`), made on the AST rather than the text:
  `yaml.load`→`safe_load`, Flask `debug=True`→`False`, `verify=False` removed,
  `Secure`/`HttpOnly` cookie flags, `random`→`secrets.SystemRandom`. Variables
  are never overwritten and strings or comments that merely contain the call are
  never touched. Each states the behaviour change it may cause.
- *SQL and command injection* (`sqlcmd_fix.py`), also on the AST. A string-built
  query becomes a bound parameter (`?`, `%s` or SQLAlchemy `:p0`, chosen from the
  database driver the file imports) and the values move into the `execute()`
  call; a shell string becomes an argument list. Anything outside a recognised
  shape is refused rather than guessed: a value used as a table or column name,
  an unknown driver, a query variable used twice, a command with a pipe,
  redirect, glob or variable, or a whole command held in a variable. A value
  that becomes one argument can still start with `-` and be read as an option;
  the rationale says so.

**What that covers, measured.** On the Flask fixture Trivy reports 40
advisories. Applying within the current major produced 5 patches, 0 reverted,
resolving **17 of 40**; the other 23 are fixed only on a later major (Flask 3,
Jinja2 3, PyYAML 5.4, urllib3 2, Werkzeug 3). With major upgrades allowed it is
6 patches and 0 advisories remaining, verified by a Trivy rescan. An earlier
version of this document claimed 40 of 55 findings (73%) were auto-remediable;
that counted advisories for which a fix *exists*, not ones that are safe to
apply unattended, and it is superseded by the figures above. For code findings,
7 across the Flask and FastAPI fixtures have a rewrite (3 and 4), and all 7 are
confirmed gone by rescan. On the 26 human-authored Python repositories of
RealVuln (`python -m benchmarks.fix_coverage`), 18 of 41 SQL-injection findings
and 5 of 14 command-injection findings get a fixed rewrite, and every one of
those 23 is confirmed gone by rescan. The rest are refused, not guessed, and
stay proposals, as do hashing and XSS. The rescan counts findings of the same
rule in the file, so fixing one of two identical findings verifies; before that
change a second `os.system` call made every fix read as unfixed.

**Tier B — proposed for review.** Everything a model writes, and major-version
bumps. These are never applied unattended, and `# nosec` suppressions are
excluded too, since they hide a finding rather than fix it.

### The apply sequence

1. refuse anything whose provenance is not deterministic
2. preflight in a temporary tree — the repository is untouched
3. back the file up
4. write
5. run the project's own test suite
6. restore from the backup if it fails, or if anything raises

A repository with **no** test suite reverts by default: absence of failure is
not evidence of success. `require_tests=False` makes accepting that explicit,
and the result then says so rather than implying the tests passed. If the
rollback itself fails the outcome is `rollback_failed`, the backup is kept,
and the detail names its path.

### Grounded patch generation

For single-line findings the model is never asked for a diff. It returns the
replacement line; the original comes from the file and `difflib` builds the
hunk, so the model cannot invent surrounding code.

This path was previously dead — it asked the model to echo the original line
back and discarded the answer unless both parsed, which a 3B model managed on
0 of 5 cases. It now takes the original from the file and asks only for the
replacement, which fires on **5 of 5**, producing single-line patches with
1.0 invented identifiers against 7.9 for the fine-tuned model writing diffs
directly.

Where a replacement needs an import, `import_fix` adds it from the AST — it
knows what the module already imports and where the import block ends. Only
standard-library modules on an explicit allowlist are inserted; a missing
third-party import is a dependency decision, not a formatting one.

**Known limit.** Single-line grounding cannot perform edits that span lines.
A parameterised SQL query still needs its `cursor.execute(query)` updated to
pass the parameter, and that is a semantic change with no single answer
derivable from the AST. Those patches are complete in the line they touch and
incomplete in the call they leave behind, and are surfaced as proposals.

## Fine-tuning

Two QLoRA adapters were trained on Qwen2.5-Coder-3B-Instruct (4-bit NF4, LoRA rank 16 / alpha 32, 7 target modules, 29.9M trainable parameters). The v3 dataset is 4,878 security fix pairs drawn from CVEfixes, CrossVul and SecuCoder.

Adapters are **not** in this repository — `adapter_model.safetensors` is 120 MB, past GitHub's file limit. They are distributed via the Hugging Face Hub.

**Result: neither adapter beat the un-finetuned base model.** Measured across 5 vulnerability classes and 2 prompt shapes with `benchmarks/compare_adapters.py`:

| model | structural score | invented identifiers per patch |
|---|---|---|
| base | **1.000** | **1.5** |
| v2 | 0.850 | 5.7 |
| v3 | 0.950 | 7.9 |

Both folders contain PEFT LoRA adapters, not standalone Ollama models. They
require the original Qwen2.5-Coder-3B-Instruct weights plus a PEFT runtime.
Production routing intentionally remains on the quantized base model because
the adapters use more runtime machinery and produced less usable patches.

The cause is distributional. Only 20.5% of the training pairs are minimal fixes (one hunk, ≤2 added lines); the median target diff adds 5 lines and the mean 8.1, because CVEfixes contains real commits with refactors and tests alongside the fix. The model learned that shape and hallucinates surrounding code when asked for a one-line patch.

This also shows the structural score is inadequate as a quality gate: all three models scored 1.00 on the same SQL injection case, while only the base model produced a usable patch. The confidence threshold in `llm/router.py` checks diff *syntax*, not whether the vulnerability is fixed.

## Evaluation

Ground truth is annotated by two independent annotators, with Cohen's κ gating acceptance at ≥ 0.6. `annotate.py --make-blind` produces a template with the other annotator's columns stripped, so agreement is measured between genuinely independent judgements, and every ground-truth row records how it was produced (`annotation_mode`) — a claim of human review is refused unless the per-row review markers are present.

Known limitations, stated rather than worked around:

- Scanner recall is measured separately, on the OWASP Benchmark for Python v0.1 (1,230 labelled Flask cases, GPL-3.0, cloned outside this repository). A finding counts only if it concerns the weakness the case plants: Bandit's import notices had been counting as detections. Category-aware, Bandit alone has TPR 46.9% / FPR 10.7%, Semgrep 56.2% / 24.6%, and the two combined 79.2% / 31.6%. (An earlier 49.6% figure counted any finding as a detection and is superseded.) `benchmarks/owasp_benchmark.py` prints the per-category table.
- **RealVuln** ([kolega-ai/Real-Vuln-Benchmark](https://github.com/kolega-ai/Real-Vuln-Benchmark), Apache-2.0, ground-truth v3.1.1, cloned outside this repository) supplies independently labelled real applications: 26 human-authored Python and 16 JavaScript repositories pinned to commits, with 976 manually reviewed vulnerabilities and 124 false-positive traps (the other 45 Python/JS repos are LLM-generated and are not used). `benchmarks/realvuln.py` scans them and labels each finding by the benchmark's own rule (same file, an acceptable CWE, within 10 lines). Only 321 findings have a strong label (313 true, 8 traps); about 800 match nothing and are labelled false with `label_basis: unmatched`, which is weak, because the reviewers' list is not exhaustive. The combined dataset uses the strong rows; `ground_truth.json` holds both. **Recall: 32.0% of listed vulnerabilities (312 of 976; JavaScript 34.4%, Python 31.0%).** It was 16.5% at the start: 24.1% after the web-layer rules, 25.0% after SSRF, 32.0% after a JavaScript rule set (`rules/semgrep-js.yml`: error disclosure, hardcoded secrets and credentials, insecure session cookies, NoSQL injection, weak password hashing, unsafe deserialization, SQL built by concatenation). JavaScript alone went from 8.3% to 34.4%. Hardcoded credentials, SQL injection, deserialization, command injection and weak crypto are found 59-79% of the time. After adding `rules/semgrep-web.yml` (template XSS such as `|safe`, `<%-`, `autoescape off`; Django `csrf_exempt` and `mark_safe`; framework and Express reflected XSS) and `scanners/webcheck.py` (project-level missing-CSRF and missing-authentication checks), XSS went from 4 to 38 of 121, CSRF from 0 to 25 of 47, and missing authentication from 0 to 10 of 34. These findings are low confidence and their precision against the list is modest (missing authentication 42%, CSRF-exempt 50%, missing CSRF protection 18%, `innerHTML` 14%); unmatched findings are not necessarily wrong. A rule for POST forms without a token was removed after it added about 50 alarms for 1 listed vulnerability. SSRF taint rules (Python and JavaScript, plus a low-confidence rule for helpers that fetch a URL parameter) and access-control checks (an admin-style path guarded only by a login check; a record fetched by a request id with no owner check) followed: overall recall is now **25.0% (244 of 976)**, SSRF went from 0 to 7 of 27 and access control from 4 to 6 of 57. Access control remains the weakest class: real authorization flaws are about what a function means, and the object-access check matched nothing on the list. Rate limiting and denial of service are still found roughly never.
- The Python rules found two real path traversals in the Flask and FastAPI fixtures that Bandit cannot see; `tests/test_semgrep_python_rules.py` pins them.
- Semgrep OSS taint is field-insensitive on containers, so benchmark cases that hide taint in a dict or configparser value cause both misses and false alarms. Propagator rules were tried and removed: they raised recall but lowered TPR-FPR (44.9 against 47.6), and the ablation is recorded in the rule file.
- **Rankers do not transfer between the synthetic benchmark and real applications.** In-domain, RF reaches AUC 0.88 and LR 0.86 (cross-validated, 1,525 labelled findings). Trained on the benchmark and tested on the real applications they fall to 0.59-0.61, below the severity baseline (0.70; 0.84 on the Python targets alone). Trained on real applications and tested on the benchmark they fall below chance. In-domain scores therefore say little about deployment, and the shipped ranker should be read with that in mind.
- Two scanners agreeing is the one signal that held: corroborated findings are 93.8% true positives against 29.6% (Bandit alone) and 19.5% (Semgrep alone). It is a ranker feature (`corroboration_count`) and is also a standalone baseline in `benchmarks/generalisation.py`. Only 9 of the 158 real-application rows are corroborated, so this is a small sample.
- The fine-tuned adapters were never uploaded and the local copies are gone; the results above stand, but the adapters cannot be re-evaluated without retraining.
- Labels on the two Python fixtures are AI-drafted and human-reviewed by one person (Flask κ = 0.836 between draft and review); the FastAPI set was labelled by a first annotator whose notes are provisional drafts and then by a second person working blind from a packet with the first labels removed: κ = 0.92 on the 25 findings both labelled (24 agree; the one disagreement, a `B108` that only returns a `/tmp` string, is unresolved and counted as the first annotator's true positive). Three findings the first annotator left blank are excluded from the ground truth. With 25 rows the interval around κ is wide. The Flask set is not independent two-human agreement.

## Security Constraints

- Tree-sitter parses source files; no `eval()` or `exec()` on repo code
- File snippets passed to the LLM are wrapped in explicit delimiters with an untrusted-content notice
- `repo_path` must resolve under an allowed root before any file read. Roots come from `SENTINEL_ALLOWED_ROOTS` (os-pathsep separated) and default to the user's home directory; `resolve()` collapses symlinks and `..`, so confinement cannot be escaped by a crafted path
- Scanner output parsed as JSON; never `eval()`d
- Trivy secrets stored as type + location only — no raw secret values
- Patch autonomy is derived from provenance, never from caller input. Only
  advisory-derived patches may be applied without a developer; everything a
  model writes stays a proposal
- **`apply_fix` writes to your files.** It is the only tool that does. Every
  write is preceded by a backup and followed by the test suite, and reverted
  if that fails
- **The test runner executes code from the target repository.** This is the
  one place Sentinel does so — everything else parses or reads — and it is
  the deliberate exception to the rule above, because a patch cannot be shown
  to preserve behaviour without running the tests. It is opt-in
  (`TestRunner(allow_execution=True)`), detection never executes anything,
  and it should only be enabled for a repository whose tests the developer
  would run themselves
- Proposals are applied only to an isolated temporary copy for preflight syntax
  and targeted rescan checks; the target repository is never modified
- All LLM tasks use Qwen2.5-Coder 3B to avoid model swapping on 6 GB VRAM;
  confidence is based on deterministic validation, not model self-rating

## Team

| Member | Areas |
|--------|-------|
| Ammar Ahmed Abbasi | MCP server, orchestration |
| Muhammad Alam | Scanners, context graph |
| Marif Ahmed | LLM adapter, ranker, ML experiment |
| Shaheer ul Ibrahim | Verification, audit, evaluation harness |

**Supervisor:** Dr. Lubna Aziz  
**Institution:** Iqra University — FYP-II, 2025–26
