"""Matching rule used to label findings from the RealVuln ground truth."""

from benchmarks.realvuln import match_entry

ENTRY = {
    "id": "e1", "file": "app/views.py", "primary_cwe": "CWE-89",
    "acceptable_cwes": ["CWE-89", "CWE-943"],
    "location": {"start_line": 40, "end_line": 45},
}


def _f(**kw):
    base = {"file_path": "app/views.py", "cwe_id": "CWE-89", "line_start": 42}
    base.update(kw)
    return base


def test_matches_inside_the_range():
    assert match_entry(_f(), [ENTRY]) is ENTRY


def test_ten_line_window_either_side():
    assert match_entry(_f(line_start=55), [ENTRY]) is ENTRY
    assert match_entry(_f(line_start=30), [ENTRY]) is ENTRY
    assert match_entry(_f(line_start=56), [ENTRY]) is None
    assert match_entry(_f(line_start=29), [ENTRY]) is None


def test_acceptable_cwe_matches_and_other_does_not():
    assert match_entry(_f(cwe_id="CWE-943"), [ENTRY]) is ENTRY
    assert match_entry(_f(cwe_id="CWE-79"), [ENTRY]) is None


def test_finding_without_a_cwe_never_matches():
    assert match_entry(_f(cwe_id=None), [ENTRY]) is None


def test_path_matches_by_suffix_and_separator_style():
    assert match_entry(_f(file_path="app\\views.py"), [ENTRY]) is ENTRY
    assert match_entry(_f(file_path="repo/app/views.py"), [ENTRY]) is ENTRY
    assert match_entry(_f(file_path="other/views.py"), [ENTRY]) is None
