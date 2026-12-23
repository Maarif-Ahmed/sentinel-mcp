# 14 — Implementation Status and Departures from Documents 01–13

Documents 01–13 were written before remediation, the Python Semgrep rules and
the generalisation test existed. Where they disagree with this page, **this
page and the code are authoritative**. The originals are left unedited so the
design history stays readable; contradicted lines carry a pointer here.

## Departures

| Earlier claim | Now | Why |
|---|---|---|
| 01, 04: advisory only; `requires_developer_action` always `True`; all tools read-only | Derived from provenance. `apply_fix` and `remediate_dependencies` write files, but only deterministic patches (`advisory_database`, `rule_transform`). Model patches and major-version bumps stay proposals. | The project title includes *Automated Remediation*. Autonomy is limited to changes with one correct answer. |
| 07: repo code is never executed | The opt-in `TestRunner` executes the target's own test suite. Detection never executes anything. | A fix is only accepted if the project's tests still pass; absence of a suite counts as failure, not success. |
| 06: ML ranker generalises | In-domain AUC 0.86-0.88, but trained on the synthetic benchmark and tested on real apps it is 0.59-0.61, below the severity baseline (0.70). | Source-held-out test, `benchmarks/generalisation.py`. |
| 09: recall not measured | Measured on OWASP Benchmark for Python v0.1, category-aware: Bandit 46.9% TPR, Semgrep 56.2%, combined 79.2% (FPR 31.6%). | Earlier 49.6% counted any finding, including import notices, as a detection. |
| 02, 11: Semgrep for JavaScript | 13 taint-mode Python rules (`rules/semgrep-python.yml`) | Bundled rules were JS-only; Bandit findings had nothing to be confirmed against. |
| 11: 73% auto-remediable | 17 of 40 Flask advisories within-major (5 patches, 0 reverted); 40 of 40 with majors allowed. 7 code findings have fixed rewrites, all confirmed by rescan. | The 73% counted advisories that *have* a fix, not ones safe to apply unattended. |
| 06: fine-tuned adapters ship | Neither adapter beat the base model; the adapters were never uploaded and are lost. | See README, Fine-tuning. |

## Added since: web-layer detection

| Addition | What it covers | Measured on RealVuln (976 listed vulnerabilities) |
|---|---|---|
| `rules/semgrep-web.yml` | Template XSS (`|safe`, `<%-`, `autoescape off`), Django `csrf_exempt`/`mark_safe`, framework and Express reflected XSS, `innerHTML` | XSS 4 to 38 of 121 |
| `scanners/webcheck.py` | Project-level absence checks: no CSRF protection, no authentication on a route. Parses source, executes nothing. | CSRF 0 to 25 of 47, missing authentication 0 to 10 of 34 |

SSRF taint rules and access-control checks were added afterwards: SSRF 0 to 7 of 27, access control 4 to 6 of 57. Overall recall 16.5% to 25.0%. Precision against the list is modest (18-50%
by rule) and these findings are low confidence by design.

## Threat-model additions (supplements 07)

- **Target code execution (test runner).** Opt-in, off by default. Residual
  risk: a malicious repository's tests run with the user's privileges.
  Mitigation: explicit `allow_execution`, refusal when no suite exists.
- **Pin downgrade.** Sequential fixes could re-introduce a CVE; target is chosen
  once per package and never below the file's current pin.
- **Silent patch corruption.** Preflight in a temporary tree, backup, tests,
  rollback; a rescan must show the finding gone or the patch is refused.
- **Merged findings lose provenance.** `merged_from` records absorbed reports so
  labels and audit entries follow the finding.

## Known limits

- Semgrep OSS taint is field-insensitive on containers.
- Labels on the Python fixtures are AI-drafted and reviewed by one human; the
  FastAPI set has a second, blind human pass (κ 0.92 on 25 rows; 1 disagreement unresolved). Corroborated rows number 9 of 158 real
  rows, so the agreement signal rests on a small sample.
- Dependency remediation needs a manifest the scanner understands; lockfile-only
  repositories are reported, not edited.

Later work. A JavaScript rule set (`rules/semgrep-js.yml`, 12 rules) took JavaScript recall on RealVuln from 8.3% to 34.4% (95 of 276) and overall recall to 32.0% (312 of 976). Highest precision against the list: error disclosure 16 of 16, hardcoded secret key 5 of 5, session cookie flag 3 of 3, hardcoded credential 10 of 13; weakest: NoSQL injection 6 of 26, CSRF 0 of 21. Two scanner faults were found by this work: a vendored directory of 1,500 library files made Semgrep time out and report nothing (`vulnnodeapp`), and one unparsable file discarded every Semgrep finding for its repository (`vulnerable-node`). Vendored paths are now excluded, and a whole-repository scan keeps its findings and reports the skipped files as `partial`; a single-file rescan stays strict. `sqlcmd_fix.py` adds deterministic SQL and command-injection rewrites: 18 of 41 and 5 of 14 on the Python repos, all 23 confirmed by rescan. With RealVuln's strong labels the real-application set is now 93% positive (577 rows, 536 true), so AUC on it has little discriminating power; the earlier learned-ranker conclusion (no transfer, severity at least as good) is unchanged.
