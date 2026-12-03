"""CycloneDX VEX reviews: bom-ref grammar, analysis states and justifications,
version ranges, component linking, report deduplication and the VEX stage
machine.

A review walks ``declared -> parsed -> linked -> evaluated -> released`` and a
failed stage leaves the session at the stage it already reached.
"""

from __future__ import annotations

import copy
import re

STAGES = ("declared", "parsed", "linked", "evaluated", "released")
STATES = (
    "resolved",
    "resolved_with_pedigree",
    "exploitable",
    "in_triage",
    "false_positive",
    "not_affected",
)
JUSTIFICATIONS = (
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
)
RESPONSES = (
    "can_not_fix",
    "will_not_fix",
    "update",
    "rollback",
    "workaround_available",
)
VERSION_STATUS = ("affected", "unaffected", "unknown")

_BOMREF = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._:@/-]*[A-Za-z0-9])?\Z")
_VERSION = re.compile(
    r"(?:0|[1-9][0-9]*)"
    r"(?:\.(?:0|[1-9][0-9]*)){0,2}\Z"
)
_MAX_REF = 128


def parse_bomref(ref):
    """Validate one CycloneDX bom-ref."""
    if not isinstance(ref, str) or not ref or len(ref) > _MAX_REF:
        raise ValueError("bom-ref must be a short non-empty string")
    if not _BOMREF.match(ref):
        raise ValueError("malformed bom-ref: %r" % (ref,))
    return ref


def parse_analysis(analysis):
    """Validate a VEX analysis block."""
    if not isinstance(analysis, dict):
        raise ValueError("analysis must be a mapping")
    if set(analysis) - {"state", "justification", "detail", "response"}:
        raise ValueError("analysis has unknown fields")
    state = analysis.get("state")
    if state not in STATES:
        raise ValueError("unknown VEX state: %r" % (state,))
    justification = analysis.get("justification")
    if justification is not None and justification not in JUSTIFICATIONS:
        raise ValueError("unknown justification: %r" % (justification,))
    if state == "not_affected" and justification is None:
        raise ValueError("not_affected analysis needs a justification")
    detail = analysis.get("detail")
    if detail is not None and (not isinstance(detail, str) or not detail):
        raise ValueError("detail must be a non-empty string")
    response = analysis.get("response", [])
    if not isinstance(response, (list, tuple)):
        raise ValueError("response must be a sequence")
    for item in response:
        if item not in RESPONSES:
            raise ValueError("unknown response: %r" % (item,))
    return {
        "state": state,
        "justification": justification,
        "detail": detail,
        "response": list(response),
    }


def parse_version(text):
    """Parse a canonical dotted version into a padded three part tuple."""
    if not isinstance(text, str) or not _VERSION.match(text):
        raise ValueError("malformed version: %r" % (text,))
    parts = [int(part) for part in text.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def version_in_range(version, spec):
    """Evaluate a ``vers:semver/...`` range against a version."""
    current = parse_version(version)
    if not isinstance(spec, str) or not spec.startswith("vers:semver/"):
        raise ValueError("range must use the vers:semver scheme")
    body = spec[len("vers:semver/"):]
    clauses = body.split("|")
    if not body or any(not clause.strip() for clause in clauses):
        raise ValueError("range has an empty constraint")
    for clause in clauses:
        clause = clause.strip()
        for operator in (">=", "<=", ">", "<", "="):
            if clause.startswith(operator):
                target = parse_version(clause[len(operator):])
                break
        else:
            raise ValueError("unknown range operator: %r" % (clause,))
        if operator == ">=":
            ok = current >= target
        elif operator == ">":
            ok = current > target
        elif operator == "<=":
            ok = current <= target
        elif operator == "<":
            ok = current < target
        else:
            ok = current == target
        if not ok:
            return False
    return True


def link_components(vulnerabilities, components):
    """Link every affect reference to a known component."""
    if not isinstance(components, (list, tuple)) or not components:
        raise ValueError("a VEX document needs components")
    known = set()
    for ref in components:
        value = parse_bomref(ref)
        if value in known:
            raise ValueError("duplicate component reference: %r" % (value,))
        known.add(value)
    if not isinstance(vulnerabilities, (list, tuple)) or not vulnerabilities:
        raise ValueError("a VEX document needs vulnerabilities")
    linked = {}
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            raise ValueError("vulnerabilities must be mappings")
        identifier = vulnerability.get("id")
        if not isinstance(identifier, str) or not identifier:
            raise ValueError("vulnerability needs an id")
        affects = vulnerability.get("affects")
        if not isinstance(affects, (list, tuple)) or not affects:
            raise ValueError("vulnerability %s has no affects" % identifier)
        refs = []
        for affect in affects:
            if not isinstance(affect, dict):
                raise ValueError("affects must be mappings")
            ref = parse_bomref(affect.get("ref"))
            if ref not in known:
                raise ValueError(
                    "affect references an unknown component: %r" % (ref,)
                )
            if ref in refs:
                raise ValueError("duplicate affect reference: %r" % (ref,))
            refs.append(ref)
        linked[identifier] = refs
    return linked


def _signature(vulnerability):
    affects = []
    seen_refs = set()
    raw_affects = vulnerability.get("affects")
    if not isinstance(raw_affects, (list, tuple)) or not raw_affects:
        raise ValueError("vulnerability has no affects")
    for affect in raw_affects:
        if not isinstance(affect, dict):
            raise ValueError("affects must be mappings")
        ref = parse_bomref(affect.get("ref"))
        if ref in seen_refs:
            raise ValueError("duplicate affect reference: %r" % (ref,))
        seen_refs.add(ref)
        statuses = []
        entries = affect.get("versions")
        if not isinstance(entries, (list, tuple)) or not entries:
            raise ValueError("affect needs version entries")
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) - {"version", "range", "status"}:
                raise ValueError("version entries need version, range or status")
            status = entry.get("status")
            if status not in VERSION_STATUS:
                raise ValueError("unknown version status: %r" % (status,))
            if "version" in entry:
                label = "v:" + ".".join(str(part) for part in parse_version(entry["version"]))
            elif "range" in entry:
                version_in_range("0.0.0", entry["range"])
                label = "r:" + entry["range"]
            else:
                raise ValueError("version entry needs a version or a range")
            statuses.append((label, status))
        affects.append((ref, tuple(sorted(statuses))))
    analysis = parse_analysis(vulnerability.get("analysis"))
    return (tuple(sorted(affects)), analysis["state"], analysis["justification"])


def dedupe_reports(vulnerabilities):
    """Collapse identical reports and refuse conflicting duplicates."""
    if not isinstance(vulnerabilities, (list, tuple)) or not vulnerabilities:
        raise ValueError("a VEX document needs vulnerabilities")
    seen = {}
    reports = []
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            raise ValueError("vulnerabilities must be mappings")
        identifier = vulnerability.get("id")
        if not isinstance(identifier, str) or not identifier:
            raise ValueError("vulnerability needs an id")
        signature = _signature(vulnerability)
        if identifier in seen:
            if seen[identifier] != signature:
                raise ValueError("conflicting reports for %s" % identifier)
            continue
        seen[identifier] = signature
        reports.append(vulnerability)
    return reports


def open_review(document):
    """Open a VEX review in the declared stage."""
    if not isinstance(document, dict):
        raise ValueError("VEX document must be a mapping")
    if document.get("bomFormat") != "CycloneDX":
        raise ValueError("bomFormat must be CycloneDX")
    if document.get("specVersion") not in ("1.4", "1.5"):
        raise ValueError("unsupported CycloneDX version")
    metadata = document.get("metadata")
    if not isinstance(metadata, dict):
        raise ValueError("VEX document needs metadata")
    component = metadata.get("component")
    if not isinstance(component, dict):
        raise ValueError("metadata needs a component")
    parse_bomref(component.get("bom-ref"))
    if not isinstance(document.get("components"), (list, tuple)):
        raise ValueError("VEX document needs components")
    if not isinstance(document.get("vulnerabilities"), (list, tuple)):
        raise ValueError("VEX document needs vulnerabilities")
    return {
        "stage": "declared",
        "document": copy.deepcopy(document),
        "linked": None,
        "reports": None,
        "summary": None,
        "released": False,
    }


def _parse_document(document):
    refs = []
    for item in document["components"]:
        if not isinstance(item, dict):
            raise ValueError("components must be mappings")
        refs.append(parse_bomref(item.get("bom-ref")))
    if len(refs) != len(set(refs)):
        raise ValueError("component references must be unique")
    vulnerabilities = document["vulnerabilities"]
    if not vulnerabilities:
        raise ValueError("VEX document needs vulnerabilities")
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            raise ValueError("vulnerabilities must be mappings")
        identifier = vulnerability.get("id")
        if not isinstance(identifier, str) or not identifier:
            raise ValueError("vulnerability needs an id")
        affects = vulnerability.get("affects")
        if not isinstance(affects, (list, tuple)) or not affects:
            raise ValueError("vulnerability %s has no affects" % identifier)
        seen_refs = set()
        for affect in affects:
            if not isinstance(affect, dict):
                raise ValueError("affects must be mappings")
            ref = parse_bomref(affect.get("ref"))
            if ref in seen_refs:
                raise ValueError("duplicate affect reference: %r" % (ref,))
            seen_refs.add(ref)
            versions = affect.get("versions")
            if not isinstance(versions, (list, tuple)) or not versions:
                raise ValueError("affect needs version entries")
            for entry in versions:
                if not isinstance(entry, dict):
                    raise ValueError("version entries must be mappings")
                if set(entry) - {"version", "range", "status"}:
                    raise ValueError("version entries have unknown fields")
                if entry.get("status") not in VERSION_STATUS:
                    raise ValueError("unknown version status")
                if "version" in entry:
                    parse_version(entry["version"])
                elif "range" in entry:
                    version_in_range("0.0.0", entry["range"])
                else:
                    raise ValueError("version entry needs a version or a range")
        analysis = parse_analysis(vulnerability.get("analysis"))
        vulnerability["analysis"] = analysis
    return refs, vulnerabilities


def advance_review(session, stage, payload=None):
    """Return a new VEX review moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live VEX review")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("VEX stages advance exactly one step at a time")
    state = copy.deepcopy(session)
    document = state["document"]
    if stage == "parsed":
        if payload is not None:
            raise ValueError("parsing takes no payload")
        state["refs"], state["document"]["vulnerabilities"] = _parse_document(document)
    elif stage == "linked":
        if payload is not None:
            raise ValueError("linking takes no payload")
        state["linked"] = link_components(document["vulnerabilities"], state["refs"])
    elif stage == "evaluated":
        if payload is not None:
            raise ValueError("evaluation takes no payload")
        reports = dedupe_reports(document["vulnerabilities"])
        summary = {}
        for vulnerability in reports:
            analysis = vulnerability["analysis"]
            statuses = set()
            for affect in vulnerability["affects"]:
                for entry in affect["versions"]:
                    statuses.add(entry["status"])
            if analysis["state"] == "exploitable" and "affected" not in statuses:
                raise ValueError("exploitable needs at least one affected version")
            if analysis["state"] == "not_affected" and "affected" in statuses:
                raise ValueError("not_affected entries cannot carry affected status")
            summary[analysis["state"]] = summary.get(analysis["state"], 0) + 1
        state["reports"] = reports
        state["summary"] = summary
    else:
        if payload is not None:
            raise ValueError("release takes no payload")
        if state["reports"] is None:
            raise ValueError("reports must be evaluated first")
        if "in_triage" in state["summary"]:
            raise ValueError("in_triage reports block the release")
        state["released"] = True
    state["stage"] = stage
    return state


def review_vex(document):
    """Run the whole VEX review pipeline in one call."""
    session = open_review(document)
    session = advance_review(session, "parsed")
    session = advance_review(session, "linked")
    session = advance_review(session, "evaluated")
    session = advance_review(session, "released")
    return {
        "released": True,
        "components": len(session["refs"]),
        "vulnerabilities": len(session["reports"]),
        "by_state": dict(sorted(session["summary"].items())),
    }
