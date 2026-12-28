"""SARIF 2.1.0 for code-scanning dashboards (GitHub, GitLab, Azure DevOps)."""

from __future__ import annotations

import json
from typing import Any

from pluginspector import __version__
from pluginspector.models import Finding, PluginReport, Report, Severity
from pluginspector.reach.profiles import ENTRY_STANDS_FOR
from pluginspector.report.sanitize import clean
from pluginspector.rules.registry import load_rules

SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://pluginspector.github.io/pluginspector/"
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.0",
    Severity.HIGH: "7.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
}
LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def _plugin_dir(pr: PluginReport) -> str:
    """Where a plugin sits inside a multi-plugin target (a marketplace)."""
    entry = pr.plugin.marketplace_entry
    if entry is not None and entry.source_kind == "local":
        return entry.location.removeprefix("./").strip("/")
    return pr.plugin.name


def _uri(pr: PluginReport, f: Finding, prefix: bool) -> str:
    path = f.location.path if f.location else ""
    if not path:
        path = pr.plugin.manifests[0].path if pr.plugin.manifests else "."
    path = path.replace("\\", "/").lstrip("/")
    # What a marketplace entry declares stands in the marketplace's own file.
    listed = path in ENTRY_STANDS_FOR and path not in {x.path for x in pr.plugin.files}
    return f"{_plugin_dir(pr)}/{path}" if prefix and not listed else path


def _result(pr: PluginReport, f: Finding, prefix: bool) -> dict[str, Any]:
    physical: dict[str, Any] = {"artifactLocation": {"uri": _uri(pr, f, prefix)}}
    if f.location is not None and f.location.start_line and f.location.start_line > 0:
        physical["region"] = {"startLine": f.location.start_line}
    props: dict[str, Any] = {"inert": f.inert, "confidence": float(f.confidence)}
    llm_tags = [t for t in f.tags if t in ("llm-confirmed", "llm-unconfirmed")]
    if llm_tags:
        props["tags"] = llm_tags
    explanation = pr.llm.explanations.get(f.fingerprint) if pr.llm else None
    if explanation:
        props["llmExplanation"] = clean(explanation, 1000)
    result: dict[str, Any] = {
        "ruleId": f.rule_id,
        "level": LEVEL[f.severity],
        "message": {"text": clean(f.message, 1000)},
        "locations": [{"physicalLocation": physical}],
        "partialFingerprints": {"pluginspector/v1": f.fingerprint},
        "properties": props,
    }
    if f.baseline is not None:
        result["suppressions"] = [
            {"kind": "external", "justification": clean(f.baseline.reason, 1000)}
        ]
    return result


def _rule(rule_id: str, title: str) -> dict[str, Any]:
    r = load_rules().get(rule_id)
    if r is None:  # a finding whose rule left the catalog: describe it from the finding
        return {"id": rule_id, "name": rule_id, "shortDescription": {"text": title}}
    out: dict[str, Any] = {
        "id": r.id,
        "name": r.id,
        "shortDescription": {"text": r.title},
        "fullDescription": {"text": r.rationale or r.title},
        "properties": {
            "security-severity": SECURITY_SEVERITY[r.severity],
            "tags": [*r.owasp, "security"],
        },
    }
    if r.remediation:
        out["help"] = {"text": r.remediation}
    return out


def to_sarif(report: Report) -> str:
    prefix = len(report.plugins) > 1
    titles: dict[str, str] = {}
    results: list[dict[str, Any]] = []
    for pr in report.plugins:
        for f in pr.findings:
            titles.setdefault(f.rule_id, f.title)
            results.append(_result(pr, f, prefix))
    doc = {
        "$schema": SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PluginSpector",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": [_rule(rid, titles[rid]) for rid in sorted(titles)],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
