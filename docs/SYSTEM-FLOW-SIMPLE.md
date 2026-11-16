# Sentinel MCP: Simple System Flow

This document explains Sentinel MCP in simple language. You do not need to
know security, artificial intelligence, or MCP to understand it.

## 1. What is Sentinel?

Sentinel is a security helper for software developers.

It looks through a project, finds possible security problems, explains them,
suggests fixes, and checks whether a developer's change removed the warning.

Sentinel does **not** silently change the project. A person must review and
apply every proposed fix.

The main idea is:

```text
Look for problems → Understand where they are → Rank them → Explain them
                    → Suggest a fix → Check the developer's change
```

## 2. The Big Picture

```mermaid
flowchart LR
    A[Developer asks an AI client] --> B[Sentinel MCP Server]
    B --> C[Security Scanners]
    C --> D[Clean and combine results]
    D --> E[Find route and middleware context]
    E --> F[Calculate risk score]
    F --> G[Return ranked findings]
    G --> H[Local 3B AI explains or proposes a fix]
    H --> I[Sentinel tests the proposal in a temporary copy]
    I --> J[Developer reviews and applies it manually]
    J --> K[Sentinel checks the changed project again]
```

Everything runs on the developer's computer. Source code is not intentionally
sent to a cloud AI service.

## 3. Important Words

| Word | Simple meaning |
|---|---|
| Repository | The project folder Sentinel scans. |
| Scanner | A tool that looks for known security-warning patterns. |
| Finding | One possible security problem reported by a scanner. |
| Route | A web address handled by the application, such as `/api/users`. |
| Middleware | Code that runs before a route handler, such as an authentication check. |
| Context | Extra information about where a finding can be reached. |
| Risk score | A number from 0 to 1 used to sort findings. Higher means review sooner. |
| LLM | The local AI model used to explain findings and suggest small changes. |
| Patch or diff | A text description showing removed and added lines. |
| Rescan | Running a scanner again after code changes. |
| MCP | A standard that lets an AI client call Sentinel's tools. |

## 4. How a Normal Scan Works

```mermaid
flowchart TD
    A[1. Receive repository path] --> B{2. Is the path allowed?}
    B -- No --> C[Stop and return an error]
    B -- Yes --> D[3. Run available scanners]
    D --> E[4. Convert results into one common format]
    E --> F[5. Remove duplicate findings]
    F --> G[6. Read routes, handlers, middleware, and imports]
    G --> H[7. Attach context to each finding]
    H --> I[8. Calculate a transparent risk score]
    I --> J[9. Sort highest risk first]
    J --> K[10. Cache results and write an audit event]
    K --> L[11. Return findings to the AI client]
```

### Step 1: Receive the project path

The AI client calls `sentinel.scan_repository` with the absolute path of the
project folder.

### Step 2: Check the path

Sentinel checks that:

- The path is absolute.
- The path exists.
- The path is a directory.
- The final resolved path is inside an allowed root.
- `..` and symbolic links cannot escape the allowed root.

Allowed roots come from `SENTINEL_ALLOWED_ROOTS`. If it is not set, Sentinel
uses the current user's home directory.

### Step 3: Run security scanners

Sentinel supports three scanners:

| Scanner | What it checks | Uses GPU? |
|---|---|---:|
| Bandit | Security patterns in Python code. | No |
| Trivy | Vulnerable dependencies and possible secrets. | No |
| Semgrep | JavaScript and TypeScript security data flow and dangerous APIs. | No |

#### Bandit

Bandit reads Python code and reports patterns such as:

- Shell commands that may be unsafe.
- Hardcoded passwords.
- Unsafe YAML loading.
- Flask debug mode.
- Weak cryptography.
- SQL strings built in risky ways.

Bandit is pattern-based. A Bandit warning is not automatic proof that an
attacker can exploit the code.

#### Trivy

Trivy checks:

- Dependency lock files for known vulnerable package versions.
- Source files for possible secrets such as private keys and tokens.

Sentinel never stores the actual secret value reported by Trivy. It stores
only its type and location.

#### Semgrep

Semgrep provides JavaScript and TypeScript application-code scanning.

Sentinel's bundled rules currently look for:

- Request data reaching a shell command.
- Request data reaching a database query string.
- Request data reaching `sendFile`.
- Request data reaching a redirect target.
- `eval` and dynamic code execution.
- JWT decoding without signature verification.
- MD5 and SHA-1 hashing.

The first four rules use local, within-file taint analysis. In simple terms,
Semgrep follows untrusted request data from its starting point to a dangerous
function in the same file.

Semgrep is optional. It should be installed separately with:

```powershell
uv tool install semgrep
```

This keeps Semgrep's Python packages separate from Sentinel's MCP packages.

### Step 4: Normalize scanner results

Each scanner describes findings differently. The normalizer converts every
result into the same `SecurityFinding` shape:

```text
scanner + rule + file + lines + severity + confidence + CWE + message + snippet
```

It also:

- Changes file names into repository-relative POSIX paths.
- Rejects findings that point outside the repository.
- Reads at most a small source-code snippet around the affected line.
- Creates a stable `canonical_id` from the file, line, and rule or CWE.
- Combines duplicate reports while remembering scanner agreement.

### Step 5: Build application context

Scanners normally say, “There is a warning in this file.” Sentinel tries to
add, “This file is used by this web route.”

```mermaid
flowchart LR
    R[Route: GET /api/users/:id] --> M[Middleware: authMiddleware]
    R --> H[Handler: getUser]
    H --> F[File: routes/users.js]
    F --> I[Imports: services/database.js]
    I --> V[Finding in database.js]
```

Sentinel reads application structure without running project code:

- Express routes are extracted from JavaScript and TypeScript.
- Flask decorators are extracted from Python's syntax tree.
- FastAPI decorators and `Depends(...)` calls are extracted from Python's
  syntax tree.
- Static imports connect route files to helper files.
- Import traversal is limited so one entry file does not make every file look
  reachable from every route.

Context confidence has three possible values:

| Value | Meaning |
|---|---|
| `handler` | The warning line is inside the route handler itself. |
| `file` | The file is structurally reachable from a route, often through an import. |
| `unknown` | Sentinel could not connect the finding to a route. |

This is structural information only. It does not prove that middleware works,
that attacker input reaches the line, or that the problem is exploitable.

### Step 6: Rank findings

The default ranker is a visible formula, not another AI call.

It considers:

- Scanner severity.
- Scanner confidence.
- Whether the CWE is a high-impact web weakness.
- Whether a route appears exposed.
- Whether a route has an authentication-like middleware name.
- Whether a finding comes from a dependency.
- Whether multiple scanners agree.
- Whether attribution points directly to a handler.
- Whether the issue is only in a development dependency.
- Whether the file is under tests, fixtures, specs, or examples.

Every applied weight is returned in `feature_breakdown`, so a developer can
see why the score changed.

The score helps choose what to review first. It does not declare that a
finding is definitely exploitable.

## 5. Explaining a Finding

```mermaid
sequenceDiagram
    participant D as Developer
    participant C as AI Client
    participant S as Sentinel
    participant L as Local Qwen 3B

    D->>C: Explain this finding
    C->>S: explain_finding(finding_id, repo_path)
    S->>S: Confirm finding belongs to this repository
    S->>L: Send finding, context, and a small code snippet
    L-->>S: Plain-language explanation
    S->>S: Record audit event
    S-->>C: Return explanation
```

Sentinel uses `qwen2.5-coder:3b` through local Ollama. The prompt marks source
code as untrusted input and asks for a short developer-focused explanation.

The v2 and v3 folders under `models/` are research LoRA adapters. Tests showed
that they produced more invented code and less usable patches than the base
model. Sentinel therefore keeps them as research artifacts and uses the base
3B model in production.

## 6. Proposing a Fix

```mermaid
flowchart TD
    A[Developer requests a proposal] --> B{Known safe rule-based fix?}
    B -- Yes --> C[Build the patch with Python]
    B -- No --> D[Ask local 3B model to describe a minimal fix]
    D --> E{Single-line finding?}
    E -- Yes --> F[Ask only for OLD and NEW lines]
    F --> G[Python builds a correct unified diff]
    E -- No or failed --> H[Ask model for a full unified diff]
    H --> I[Validate diff structure and target line]
    C --> J[Preflight in temporary copy]
    G --> J
    I --> J
    J --> K[Return proposal for human review]
```

### Rule-based fixes

For a small number of exact patterns, normal Python code builds the fix. This
is faster and more reliable than asking an AI model.

Current examples include:

- Suppressing a known safe non-security use of random jitter.
- Turning Flask `debug=True` into `debug=False`.
- Replacing a simple unsafe `yaml.load` with `yaml.safe_load`.

### AI-generated fixes

For other findings:

1. The local model describes the smallest reasonable fix.
2. For a one-line problem, it returns only the old and new line.
3. Python verifies the old line against the real file.
4. Python constructs the diff, preserving indentation.
5. A full model-generated diff is a fallback for multi-line changes.

Sentinel does not ask the model to rate its own patch. Confidence comes from
independent, deterministic checks.

## 7. Proposal Preflight

Before returning a patch, Sentinel tests it without changing the project.

```mermaid
flowchart TD
    A[Generated diff] --> B[Check exact target file]
    B --> C[Read original file]
    C --> D[Apply diff in memory]
    D --> E[Write patched file to temporary directory]
    E --> F[Check Python or JavaScript syntax]
    F --> G{Original scanner supports targeted rescan?}
    G -- Bandit --> H[Run Bandit on temporary copy]
    G -- Other --> I[Mark targeted rescan as not implemented]
    H --> J[Return validation evidence]
    I --> J
```

The proposal contains validation fields such as:

- `diff_valid`
- `applies_cleanly`
- `syntax_valid`
- `finding_undetected`
- `target_repository_modified` (always false)
- `detail`

“Finding undetected” means only that the scanner stopped reporting it. It is
not proof that the vulnerability is completely fixed.

## 8. Manual Review and Verification

The developer reviews the proposal and applies it manually.

After that, `sentinel.verify_proposal` checks the real changed file:

```mermaid
flowchart TD
    A[Developer applies patch] --> B[Syntax check]
    B -->|Syntax broken| C[Result: syntax_error]
    B -->|Syntax valid| D[Run original scanner again]
    D -->|Equivalent finding remains| E[Result: still_detected]
    D -->|Finding is absent| F[Result: undetected_by_rescan]
    D -->|Scanner cannot run| G[Result: inconclusive]
```

Verification uses a line-independent fingerprint. This prevents a finding
from looking fixed merely because adding a line moved it to a new line number.

## 9. Continuous Watch Mode

Watch mode waits for files to change.

```mermaid
flowchart LR
    A[Developer saves files] --> B[Wait 3 seconds to group rapid saves]
    B --> C[Collect changed paths]
    C --> D[Run only relevant scanners]
    D --> E[Merge with previous full scan]
    E --> F[Find newly added findings]
    F --> G{Auto-explain enabled?}
    G -- Yes --> H[Explain new findings in background]
    G -- No --> I[Queue findings without explanations]
    H --> J[get_watch_status returns and drains queue]
    I --> J
```

Incremental behavior:

- Changed Python file: run Bandit on that file.
- Changed JavaScript or TypeScript file: run Semgrep on that file.
- Changed source file: Trivy can check that file for secrets.
- Changed dependency manifest: refresh dependency findings.
- Rebuild structural route context so route attribution remains current.

If a scanner is unavailable or crashes, Sentinel keeps its previous findings.
It does not silently remove them and pretend they were fixed.

The initial watcher scan is still a full scan. Watch state exists only while
the Sentinel process is running.

## 10. Audit Log

Sentinel records important actions in a SQLite database:

```text
~/.sentinel/audit.db
```

Events include:

- Repository scans.
- Explanations.
- Proposed fixes.
- Verification attempts.
- Report generation.
- Watch start and stop actions.

An event stores the time, repository, action, outcome, finding identity when
available, and small metadata. Audit failures do not crash security tools.

## 11. Reports

`sentinel.report` creates:

- `sentinel-report.json`: complete structured data.
- `sentinel-report.html`: a self-contained report for a browser.

The HTML report includes severity counts, scanner counts, locations, routes,
middleware names, scores, messages, and the standard safety disclaimers. It
does not require a web server or external JavaScript library.

## 12. The MCP Tools

| Tool | What it does |
|---|---|
| `ping` | Confirms that Sentinel is running. |
| `scan_repository` | Runs scanners and returns ranked findings. |
| `explain_finding` | Uses the local 3B model to explain one cached finding. |
| `propose_fix` | Creates and preflights a patch proposal. |
| `verify_proposal` | Checks the repository after manual patch application. |
| `get_audit_history` | Returns recent audit events for a repository. |
| `report` | Writes JSON and HTML reports. |
| `watch_repository` | Starts continuous incremental scanning. |
| `get_watch_status` | Returns new watch findings and drains their queue. |
| `stop_watch` | Stops the watcher. |

## 13. What Sentinel Stores

```mermaid
flowchart TD
    A[Sentinel process memory] --> B[Latest findings by repository]
    A --> C[Proposals by repository]
    A --> D[Active watcher state]
    E[SQLite audit database] --> F[Durable action history]
    G[Report folder] --> H[JSON and HTML reports]
```

### Temporary in-memory state

Findings, proposals, and watchers are kept in memory. They disappear when the
MCP server restarts.

Finding and proposal identifiers are bound to their repository. An identifier
created for repository A cannot be used with repository B.

### Durable state

Audit events and generated report files remain after a restart.

## 14. Failure Behavior

Sentinel tries to be honest when something cannot run.

| Situation | Behavior |
|---|---|
| Scanner is not installed | Report it as unavailable. |
| Explicitly requested scanner is unavailable | Mark the scan incomplete. |
| Scanner crashes or returns invalid output | Mark the scan partial or failed. |
| Semgrep reports parse errors | Reject the partial Semgrep result. |
| Ollama is not running | Return a clear local-model connection error. |
| Patch does not match the file | Preflight rejects it. |
| Syntax is broken | Verification returns `syntax_error`. |
| Rescan cannot run | Verification returns `inconclusive`. |
| Audit logging fails | Continue the main operation. |

An empty finding list is trustworthy only when the requested scanners
completed successfully.

## 15. Security and Privacy Boundaries

Sentinel deliberately follows these rules:

- Do not execute source code from the scanned repository.
- Parse source with syntax-tree tools.
- Call scanners with fixed subprocess argument lists, not shell strings.
- Parse scanner output as JSON.
- Resolve and confine repository paths before reading files.
- Do not retain raw secret values from Trivy.
- Treat source snippets as untrusted AI prompt content.
- Use a local Ollama model.
- Never automatically apply a patch to the target repository.
- Clearly say when a result is structural, estimated, or inconclusive.

## 16. Source-Code Map

| File or folder | Simple responsibility |
|---|---|
| `server.py` | Defines MCP tools, validates paths, and manages session state. |
| `orchestrator.py` | Runs the scan pipeline in the correct order. |
| `schemas.py` | Defines the shapes of findings, context, risk, proposals, verification, and audit events. |
| `scanners/base.py` | Defines the common scanner interface. |
| `scanners/bandit.py` | Runs and parses Bandit. |
| `scanners/trivy.py` | Runs and parses Trivy without retaining secrets. |
| `scanners/semgrep.py` | Runs bounded, local Semgrep scans and validates their results. |
| `rules/semgrep.yml` | Contains Sentinel's seven JavaScript and TypeScript rules. |
| `normalizer.py` | Converts scanner-specific results into one safe format. |
| `context/extractor.py` | Extracts Express routes and middleware. |
| `context/python_extractor.py` | Extracts Flask and FastAPI routes and dependencies. |
| `context/graph.py` | Connects routes, handlers, middleware, files, and imports. |
| `ranker.py` | Calculates the transparent rule-based risk score. |
| `ml/` | Contains the experimental machine-learning ranker and feature extraction. |
| `llm/ollama.py` | Sends requests to local Ollama. |
| `llm/router.py` | Selects the hardware-safe 3B model and performs structural confidence checks. |
| `remediation.py` | Builds deterministic or AI-assisted patch proposals. |
| `verification.py` | Preflights proposals and verifies manually changed files. |
| `watcher.py` | Watches files and runs incremental rescans. |
| `audit.py` | Writes and reads the SQLite audit history. |
| `report.py` | Generates JSON and self-contained HTML reports. |
| `cli.py` | Provides `sentinel serve`, `sentinel ping`, and `sentinel report`. |
| `benchmarks/` | Contains evaluation, annotation, training, and latency experiments. |
| `models/` | Stores research LoRA adapters; they are not used for production inference. |
| `tests/` | Verifies scanner, context, ranking, remediation, and safety behavior. |

## 17. One Complete Example

Imagine a developer has this Express route:

```javascript
app.get('/run', (req, res) => {
  child_process.exec(req.query.command);
});
```

The flow is:

1. Semgrep marks `req.query.command` as untrusted request data.
2. It follows that data to `child_process.exec`.
3. It reports a possible command injection finding with `CWE-78`.
4. The normalizer creates a safe `SecurityFinding`.
5. The context graph connects the line to `GET /run`.
6. The ranker sees a high-impact CWE and an apparently exposed route.
7. The finding moves near the top of the results.
8. The developer asks for an explanation.
9. The local 3B model explains why shell commands with request data are risky.
10. The developer asks for a fix proposal.
11. Sentinel creates a minimal diff and tests it in a temporary copy.
12. The developer reviews and manually applies the patch.
13. Sentinel verifies syntax and rescans.
14. The result says either `still_detected`, `undetected_by_rescan`, or
    `inconclusive`—never “definitely secure.”

That is Sentinel's complete purpose: combine scanner evidence, application
structure, transparent ranking, local AI assistance, and human control.
