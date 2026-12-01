"""Public contract tests for CycloneDX VEX reviews."""

from __future__ import annotations

import copy

import pytest

from cdxvex import (
    advance_review,
    dedupe_reports,
    link_components,
    open_review,
    parse_analysis,
    parse_bomref,
    parse_version,
    review_vex,
    version_in_range,
)

REF_A = "pkg:lib-a@1.0.0"
REF_B = "pkg:lib-b@2.0.0"


def make_vex():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"bom-ref": "pkg:app@1.0.0"}},
        "components": [{"bom-ref": REF_A}, {"bom-ref": REF_B}],
        "vulnerabilities": [
            {
                "id": "CVE-2024-0001",
                "affects": [
                    {
                        "ref": REF_A,
                        "versions": [{"version": "1.0.0", "status": "unaffected"}],
                    }
                ],
                "analysis": {
                    "state": "not_affected",
                    "justification": "code_not_reachable",
                },
            },
            {
                "id": "CVE-2024-0002",
                "affects": [
                    {
                        "ref": REF_B,
                        "versions": [{"version": "2.0.0", "status": "affected"}],
                    }
                ],
                "analysis": {"state": "exploitable"},
            },
        ],
    }


def test_bom_refs_are_canonical() -> None:
    assert parse_bomref(REF_A) == REF_A
    assert parse_bomref("SPDXRef-Package") == "SPDXRef-Package"
    for bad in ("", " pkg:a", "pkg a", "-pkg", "pkg/", "a" * 129):
        with pytest.raises(ValueError):
            parse_bomref(bad)


def test_analysis_states_and_justifications() -> None:
    parsed = parse_analysis(
        {
            "state": "not_affected",
            "justification": "code_not_present",
            "response": ["will_not_fix"],
        }
    )
    assert parsed["state"] == "not_affected"
    assert parsed["response"] == ["will_not_fix"]
    assert parse_analysis({"state": "exploitable"})["justification"] is None
    for bad in (
        {"state": "unknown"},
        {"state": "not_affected"},
        {"state": "not_affected", "justification": "trust_me"},
        {"state": "exploitable", "detail": ""},
        {"state": "exploitable", "response": ["ignore"]},
        {"state": "exploitable", "extra": 1},
    ):
        with pytest.raises(ValueError):
            parse_analysis(bad)


def test_versions_and_ranges() -> None:
    assert parse_version("1.2.3") == (1, 2, 3)
    assert parse_version("1") == (1, 0, 0)
    assert parse_version("1.2") == (1, 2, 0)
    for bad in ("01.2.3", "1.2.3.4", "v1.2.3", "", "1..2"):
        with pytest.raises(ValueError):
            parse_version(bad)
    spec = "vers:semver/>=1.2.0|<2.0.0"
    assert version_in_range("1.5.0", spec) is True
    assert version_in_range("1.2.0", spec) is True
    assert version_in_range("2.0.0", spec) is False
    assert version_in_range("1.0.0", "vers:semver/<1.0.0") is False
    assert version_in_range("1.0.0", "vers:semver/=1.0.0") is True
    for bad in ("", ">=1.0.0", "vers:npm/>=1", "vers:semver/", "vers:semver/~1"):
        with pytest.raises(ValueError):
            version_in_range("1.0.0", bad)


def test_linking_and_deduplication() -> None:
    vex = make_vex()
    linked = link_components(
        vex["vulnerabilities"], [REF_A, REF_B]
    )
    assert linked == {"CVE-2024-0001": [REF_A], "CVE-2024-0002": [REF_B]}
    with pytest.raises(ValueError):
        link_components(vex["vulnerabilities"], [REF_A])
    with pytest.raises(ValueError):
        link_components(
            vex["vulnerabilities"], [REF_A, REF_B, REF_A]
        )
    duplicate = copy.deepcopy(vex["vulnerabilities"][0])
    same = [vex["vulnerabilities"][0], copy.deepcopy(duplicate)]
    assert dedupe_reports(same) == [same[0]]
    conflict = copy.deepcopy(duplicate)
    conflict["analysis"] = {"state": "false_positive"}
    with pytest.raises(ValueError):
        dedupe_reports([same[0], conflict])


def test_review_pipeline_is_ordered_and_atomic() -> None:
    vex = make_vex()
    session = open_review(vex)
    parsed = advance_review(session, "parsed")
    with pytest.raises(ValueError):
        advance_review(parsed, "evaluated")
    linked = advance_review(parsed, "linked")
    evaluated = advance_review(linked, "evaluated")
    released = advance_review(evaluated, "released")
    assert released["released"] is True
    assert session["stage"] == "declared"
    assert session["reports"] is None
    result = review_vex(vex)
    assert result == {
        "released": True,
        "components": 2,
        "vulnerabilities": 2,
        "by_state": {"exploitable": 1, "not_affected": 1},
    }
    broken = make_vex()
    broken["vulnerabilities"][0]["affects"][0]["versions"][0]["status"] = "affected"
    with pytest.raises(ValueError):
        review_vex(broken)
    triage = make_vex()
    triage["vulnerabilities"].append(
        {
            "id": "CVE-2024-0003",
            "affects": [
                {"ref": REF_B, "versions": [{"version": "2.0.0", "status": "unknown"}]}
            ],
            "analysis": {"state": "in_triage"},
        }
    )
    with pytest.raises(ValueError):
        review_vex(triage)