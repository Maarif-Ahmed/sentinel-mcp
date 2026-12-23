"""Tests for the ML ranker's feature vector."""

from __future__ import annotations

from sentinel.ml.features import FEATURE_NAMES, extract
from sentinel.schemas import ContextAnnotation, SecurityFinding


def _finding(**kw) -> SecurityFinding:
    base = dict(
        canonical_id="c", scanner="bandit", rule_id="B608", file_path="a.py",
        line_start=3, line_end=3, severity="high", confidence="high",
        cwe_id="CWE-89", message="sqli",
    )
    base.update(kw)
    return SecurityFinding(**base)


def _value(vector, name):
    return vector[FEATURE_NAMES.index(name)]


def test_vector_is_aligned_with_the_feature_names():
    assert len(extract(_finding(), None)) == len(FEATURE_NAMES)


def test_a_finding_seen_by_one_scanner_has_no_corroboration():
    assert _value(extract(_finding(), None), "corroboration_count") == 0.0


def test_corroboration_counts_the_other_scanners_that_agreed():
    one = _finding(corroborated_by=["semgrep"])
    two = _finding(corroborated_by=["semgrep", "trivy"])

    assert _value(extract(one, None), "corroboration_count") == 1.0
    assert _value(extract(two, None), "corroboration_count") == 2.0


def test_corroboration_does_not_disturb_the_other_features():
    plain = extract(_finding(), ContextAnnotation(route_path="/x"))
    agreed = extract(_finding(corroborated_by=["semgrep"]), ContextAnnotation(route_path="/x"))

    differing = [
        FEATURE_NAMES[i] for i, (a, b) in enumerate(zip(plain, agreed)) if a != b
    ]
    assert differing == ["corroboration_count"]


def test_a_mock_without_the_attribute_is_treated_as_uncorroborated():
    class Bare:
        scanner, severity, confidence, cwe_id = "bandit", "high", "high", "CWE-89"

    assert _value(extract(Bare(), None), "corroboration_count") == 0.0
