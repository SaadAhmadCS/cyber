"""CVSS v3.1 calculator against scores from the FIRST.org reference calculator."""

import pytest

from securipulse.cvss import CVSS, V, base_score, roundup, severity_for_score

KNOWN = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
]


@pytest.mark.parametrize("vector,score", KNOWN)
def test_reference_scores(vector, score):
    assert base_score(vector) == score


def test_roundup_spec_examples():
    assert roundup(4.02) == 4.1
    assert roundup(4.0) == 4.0


@pytest.mark.parametrize("score,sev", [(0.0, "info"), (0.1, "low"), (3.9, "low"), (4.0, "medium"),
                                       (6.9, "medium"), (7.0, "high"), (8.9, "high"), (9.0, "critical")])
def test_severity_bands(score, sev):
    assert severity_for_score(score) == sev


def test_every_library_vector_is_valid():
    for name, vec in V.items():
        if vec is None:
            continue
        s = base_score(vec)
        assert 0.0 <= s <= 10.0, name


def test_info_without_vector():
    c = CVSS.from_vector(None)
    assert c.score == 0.0 and c.severity == "info"


def test_bad_vector_rejected():
    with pytest.raises(ValueError):
        base_score("CVSS:3.1/AV:X/AC:L")
