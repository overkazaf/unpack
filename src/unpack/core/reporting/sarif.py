"""OASIS SARIF 2.1.0 report renderer compatible with GitHub Code Scanning."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from unpack.core.reporting.audit import (
    SARIF_LEVEL_MAP,
    SARIF_SECURITY_SEVERITY,
    AuditFinding,
    AuditReport,
)

_UNPACK_DOCS_BASE = "https://github.com/overkazaf/unpack"


def _normalize_sarif_uri(raw_uri: str | None, fallback: str) -> str:
    """Normalize an artifact location into a relative, forward-slash URI safe for GitHub SARIF."""
    candidate = (raw_uri or fallback or "artifact.apk").strip()
    candidate = candidate.replace("\\", "/")
    # Strip control characters and leading drive/root prefixes for relative SARIF paths
    candidate = re.sub(r"[\x00-\x1f\x7f]", "", candidate)
    candidate = re.sub(r"^[A-Za-z]:/+", "", candidate)
    candidate = candidate.lstrip("/")
    while "../" in candidate:
        candidate = candidate.replace("../", "")
    return candidate or "artifact.apk"


def _build_rule_help_markdown(finding: AuditFinding) -> str:
    lines: list[str] = [f"### {finding.title} (`{finding.rule_id}`)"]
    if finding.description:
        lines.extend(["", finding.description])
    lines.extend(
        [
            "",
            f"- **Severity**: `{finding.severity.upper()}`",
            f"- **Category**: `{finding.category}`",
        ]
    )
    if finding.remediation:
        lines.extend(["", "#### Remediation", finding.remediation])
    if finding.evidence:
        lines.extend(["", "#### Representative Evidence"])
        for ev in finding.evidence[:8]:
            lines.append(f"- `{ev}`")
    return "\n".join(lines)


def _compute_finding_fingerprint(audit: AuditReport, finding: AuditFinding, uri: str) -> str:
    ev_sig = "|".join(sorted(str(e) for e in (finding.evidence or [])[:5]))
    seed = f"{audit.target_sha256 or audit.target}::{finding.rule_id}::{uri}::{finding.title}::{ev_sig}"
    return hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()[:32]


def render_sarif(audit: AuditReport) -> dict[str, Any]:
    """Render an ``AuditReport`` as an OASIS SARIF 2.1.0 dictionary compatible with GitHub Code Scanning."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    rule_index_by_id: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    target_uri = _normalize_sarif_uri(audit.target, "target.apk")

    for finding in audit.findings:
        sev = (finding.severity or "info").lower()
        level = SARIF_LEVEL_MAP.get(sev, "note")
        sec_sev = SARIF_SECURITY_SEVERITY.get(sev, "1.0")
        rule_slug = re.sub(r"[^a-z0-9_-]", "-", finding.rule_id.lower())

        if finding.rule_id not in rules_by_id:
            rule_index_by_id[finding.rule_id] = len(rules_by_id)
            help_text = finding.remediation or finding.description or finding.title
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": re.sub(r"[^A-Za-z0-9_]", "_", finding.rule_id),
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description or finding.title},
                "helpUri": f"{_UNPACK_DOCS_BASE}#rule-{rule_slug}",
                "defaultConfiguration": {"level": level},
                "help": {
                    "text": help_text,
                    "markdown": _build_rule_help_markdown(finding),
                },
                "properties": {
                    "tags": ["security", "mobile", "android", finding.category],
                    "precision": "high" if sev in ("critical", "high", "medium") else "medium",
                    "problem.severity": level,
                    "security-severity": sec_sev,
                },
            }

        loc_uri = _normalize_sarif_uri(finding.location, target_uri)
        fp_hash = _compute_finding_fingerprint(audit, finding, loc_uri)
        msg_text = f"{finding.title}: {finding.description}" if finding.description else finding.title
        ev_md = (
            "\n\n**Evidence**: " + ", ".join(f"`{e}`" for e in finding.evidence[:8])
            if finding.evidence
            else ""
        )
        rem_md = f"\n\n**Remediation**: {finding.remediation}" if finding.remediation else ""

        result_entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "ruleIndex": rule_index_by_id[finding.rule_id],
            "level": level,
            "message": {
                "text": msg_text,
                "markdown": f"**{finding.title}** — {finding.description or ''}{ev_md}{rem_md}".strip(),
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": loc_uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": 1,
                            "startColumn": 1,
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": f"{fp_hash}:1",
                "unpackFindingHash/v1": fp_hash,
            },
            "fingerprints": {
                "unpackFindingId/v1": fp_hash,
            },
            "properties": {
                "findingId": finding.id,
                "severity": sev,
                "security-severity": sec_sev,
                "category": finding.category,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
            },
        }
        results.append(result_entry)

    artifact_entry: dict[str, Any] = {
        "location": {"uri": target_uri, "uriBaseId": "%SRCROOT%"},
    }
    if audit.target_sha256:
        artifact_entry["hashes"] = {"sha-256": audit.target_sha256}

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "UNPACK",
                        "fullName": f"UNPACK Mobile Security & Unpacking Workbench v{audit.tool_version}",
                        "semanticVersion": audit.tool_version,
                        "version": audit.tool_version,
                        "informationUri": _UNPACK_DOCS_BASE,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "artifacts": [artifact_entry],
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": audit.generated_at,
                    }
                ],
                "results": results,
                "properties": {
                    "target": audit.target,
                    "targetSha256": audit.target_sha256,
                    "grade": audit.grade,
                    "riskScore": audit.risk_score,
                },
            }
        ],
    }


def render_sarif_json(audit: AuditReport) -> str:
    """Render an ``AuditReport`` as a formatted SARIF 2.1.0 JSON string."""
    return json.dumps(render_sarif(audit), indent=2, ensure_ascii=False)


__all__ = ["render_sarif", "render_sarif_json"]
