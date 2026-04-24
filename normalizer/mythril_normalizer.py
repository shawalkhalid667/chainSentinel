"""
Mythril output → FindingSchema normaliser.

Mythril JSON structure (myth analyze -o json):
{
  "success": true,
  "error": null,
  "issues": [
    {
      "swc-id":      "107",
      "title":       "State access after external call",
      "severity":    "High",
      "contract":    "Reentrance",
      "function":    "withdrawBalance()",
      "filename":    "contracts/Reentrancy.sol",
      "lineno":      17,
      "description": "Write to persistent state following external call..."
    }
  ]
}
"""
from __future__ import annotations
from typing import Any
from normalizer.schema import Confidence, FindingSchema, Location, Severity

_SEV = {
    "high": Severity.HIGH, "medium": Severity.MEDIUM,
    "low": Severity.LOW, "informational": Severity.INFO,
}


def _slug(title: str) -> str:
    return title.lower().replace(" ", "-")


def normalise(raw: dict[str, Any]) -> list[FindingSchema]:
    findings = []
    for issue in raw.get("issues", []):
        swc_num  = issue.get("swc-id", "")
        title    = issue.get("title", "")
        severity = issue.get("severity", "")
        f = FindingSchema(
            tool="mythril",
            category=title,
            rule_id=f"mythril/{_slug(title) if title else swc_num}",
            swc_id=f"SWC-{swc_num}" if swc_num else None,
            severity=_SEV.get(severity.lower(), Severity.UNKNOWN),
            severity_raw=severity,
            # Mythril doesn't expose a confidence value — default MEDIUM
            confidence=Confidence.MEDIUM,
            message=issue.get("description", "").strip(),
            location=Location(
                file=issue.get("filename", ""),
                contract=issue.get("contract", ""),
                function=issue.get("function", ""),
                exact_line=issue.get("lineno"),
            ),
        )
        f.fingerprint = f.compute_fingerprint()
        findings.append(f)
    return findings
