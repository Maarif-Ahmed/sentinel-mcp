"""
ModelRouter — task dispatch for the hardware-bounded local LLM.

The tested RTX 4050 has 6 GB VRAM. Loading several specialist models causes
avoidable model swaps, and asking a model to rate its own patch adds latency
without independent evidence. All generative tasks therefore use the same
Qwen2.5-Coder 3B model. Patch confidence is derived only from deterministic
checks; deeper validation happens in an isolated temporary copy.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from sentinel.llm.ollama import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, OllamaProvider

if TYPE_CHECKING:
    from sentinel.schemas import SecurityFinding

# ---------------------------------------------------------------------------
# Task constants
# ---------------------------------------------------------------------------

TASK_CLASSIFY = "classify_severity"
TASK_EXPLAIN  = "explain_finding"
TASK_PATCH    = "generate_patch"
TASK_VALIDATE = "validate_diff"
TASK_FALLBACK = "fallback_patch"

CONFIDENCE_THRESHOLD = 0.7

# ---------------------------------------------------------------------------
# Model assignments and per-task inference parameters
# ---------------------------------------------------------------------------

_LOCAL_MODEL = "qwen2.5-coder:3b"
_TASK_MODELS: dict[str, str] = {task: _LOCAL_MODEL for task in (
    TASK_CLASSIFY, TASK_EXPLAIN, TASK_PATCH, TASK_VALIDATE, TASK_FALLBACK,
)}

_TASK_PARAMS: dict[str, dict] = {
    TASK_CLASSIFY: {"temperature": 0.0, "max_tokens": 64},
    TASK_EXPLAIN:  {"temperature": 0.2, "max_tokens": 512},
    TASK_PATCH:    {"temperature": 0.1, "max_tokens": 1024},
    TASK_VALIDATE: {"temperature": 0.0, "max_tokens": 128},
    TASK_FALLBACK: {"temperature": 0.1, "max_tokens": 1024},
}

# Diff validity patterns (mirrors remediation.py — no cross-import)
_DIFF_HEADER_RE = re.compile(r"^--- .+\n\+\+\+ .+", re.MULTILINE)
_HUNK_LINE_RE   = re.compile(r"^@@ -(\d+)", re.MULTILINE)


# ---------------------------------------------------------------------------
# ModelRouter
# ---------------------------------------------------------------------------


class ModelRouter:
    """
    Dispatches pipeline tasks to specialist LLMs and scores confidence for
    patch proposals.

    One OllamaProvider is created per distinct model ID and reused. Ollama
    loads and evicts models from VRAM on demand; the router does not manage
    GPU memory directly.
    """

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        timeout: int = DEFAULT_TIMEOUT,
    ) -> None:
        self._base_url   = base_url
        self._timeout    = timeout
        self._providers: dict[str, OllamaProvider] = {}

    # ------------------------------------------------------------------
    # Task routing
    # ------------------------------------------------------------------

    def for_task(self, task: str) -> OllamaProvider:
        """Return (or create) the OllamaProvider assigned to *task*."""
        model_id = _TASK_MODELS.get(task)
        if model_id is None:
            raise ValueError(
                f"Unknown task {task!r}. Valid tasks: {list(_TASK_MODELS)}"
            )
        if task not in self._providers:
            params = _TASK_PARAMS.get(task, {})
            self._providers[task] = OllamaProvider(
                model=model_id,
                base_url=self._base_url,
                timeout=self._timeout,
                **params,
            )
        return self._providers[task]

    def model_for(self, task: str) -> str:
        """Return the model ID string for a task (no network call)."""
        return _TASK_MODELS.get(task, "unknown")

    def available_tasks(self) -> dict[str, bool]:
        """Check which tasks have their assigned model available in Ollama."""
        return {task: self.for_task(task).is_available() for task in _TASK_MODELS}

    # ------------------------------------------------------------------
    # Confidence scoring
    # ------------------------------------------------------------------

    def confidence_score(
        self,
        diff: str,
        finding: "SecurityFinding",
        llm: OllamaProvider | None = None,
    ) -> float:
        """
        Compute a [0, 1] confidence score for a generated patch.

        The provider argument remains optional for API compatibility but is
        deliberately unused. Confidence must come from independent checks.
        """
        return round(self._structural_score(diff, finding), 4)

    def _structural_score(
        self, diff: str, finding: "SecurityFinding"
    ) -> float:
        """Score 0–1 from five binary diff-validity checks."""
        expected_old = f"--- a/{finding.file_path}"
        expected_new = f"+++ b/{finding.file_path}"
        checks = [
            bool(_DIFF_HEADER_RE.search(diff)),        # valid --- / +++ header
            bool(_HUNK_LINE_RE.search(diff)),           # at least one @@ hunk
            self._hunk_lines_valid(diff),               # no raw numbered context in hunk
            self._patch_covers_finding(diff, finding),  # hunk within 5 lines of finding
            expected_old in diff and expected_new in diff,  # exact target file
        ]
        return sum(checks) / len(checks)

    # ------------------------------------------------------------------
    # Static diff-validity helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _hunk_lines_valid(diff: str) -> bool:
        """Return True if every hunk line starts with ' ', '-', '+', '@', or '\\'."""
        in_hunk = False
        for line in diff.splitlines():
            if line.startswith("@@"):
                in_hunk = True
                continue
            if line.startswith(("--- ", "+++ ")):
                continue
            if in_hunk:
                if not line:
                    continue
                if line[0] not in (" ", "-", "+", "\\"):
                    return False
        return True

    @staticmethod
    def _patch_covers_finding(diff: str, finding: "SecurityFinding") -> bool:
        """Return True if any hunk is within 5 lines of the finding."""
        for m in _HUNK_LINE_RE.finditer(diff):
            if abs(int(m.group(1)) - finding.line_start) <= 5:
                return True
        return False
