"""
Slither output → FindingSchema normaliser.

Slither JSON structure (--json flag):
{
  "results": {
    "detectors": [
      {
        "check":       "reentrancy-eth",
        "impact":      "High",
        "confidence":  "Medium",
        "description": "Reentrance.withdrawBalance() ...",
        "elements": [
          {
            "type": "function",
            "name": "withdrawBalance",
            "source_mapping": {
              "filename_relative": "contracts/Reentrancy.sol",
              "lines": [15]
            },
            "type_specific_fields": {
              "parent": { "type": "contract", "name": "Reentrance" }
            }
          }
        ]
      }
    ]
  }
}
"""
from __future__ import annotations
from typing import Any
from normalizer.schema import Confidence, FindingSchema, Location, Severity

# Slither detector → SWC-ID
SLITHER_SWC: dict[str, str] = {
    "reentrancy-eth":             "SWC-107",
    "reentrancy-no-eth":          "SWC-107",
    "reentrancy-benign":          "SWC-107",
    "reentrancy-events":          "SWC-107",
    "integer-overflow":           "SWC-101",
    "tx-origin":                  "SWC-115",
    "unprotected-upgrade":        "SWC-112",
    "arbitrary-send-eth":         "SWC-105",
    "controlled-delegatecall":    "SWC-112",
    "suicidal":                   "SWC-106",
    "unchecked-lowlevel":         "SWC-104",
    "unchecked-send":             "SWC-104",
    "weak-prng":                  "SWC-120",
    "shadowing-state":            "SWC-119",
    "incorrect-constructor-name": "SWC-118",
    "locked-ether":               "SWC-132",
    "msg-value-loop":             "SWC-113",
}

_SEV = {
    "high": Severity.HIGH, "medium": Severity.MEDIUM,
    "low": Severity.LOW, "informational": Severity.INFO,
    "optimization": Severity.INFO,
}
_CONF = {
    "high": Confidence.HIGH, "medium": Confidence.MEDIUM, "low": Confidence.LOW,
}


def _location(elements: list[dict]) -> Location:
    file = contract = function = ""
    line: int | None = None
    for el in elements:
        sm = el.get("source_mapping", {})
        if sm.get("filename_relative") and not file:
            file = sm["filename_relative"]
        lines = sm.get("lines", [])
        if lines and line is None:
            line = lines[0]
        t = el.get("type", "")
        n = el.get("name", "")
        if t == "contract":
            contract = n
        elif t in ("function", "modifier") and not function:
            function = n
        parent = el.get("type_specific_fields", {}).get("parent", {})
        if parent.get("type") == "contract" and not contract:
            contract = parent.get("name", "")
    return Location(file=file, contract=contract, function=function, exact_line=line)


def normalise(raw: dict[str, Any]) -> list[FindingSchema]:
    findings = []
    for det in raw.get("results", {}).get("detectors", []):
        check = det.get("check", "")
        f = FindingSchema(
            tool="slither",
            category=check,
            rule_id=f"slither/{check}",
            swc_id=SLITHER_SWC.get(check),
            severity=_SEV.get(det.get("impact", "").lower(), Severity.UNKNOWN),
            severity_raw=det.get("impact", ""),
            confidence=_CONF.get(det.get("confidence", "").lower(), Confidence.UNKNOWN),
            message=det.get("description", "").strip(),
            location=_location(det.get("elements", [])),
        )
        f.fingerprint = f.compute_fingerprint()
        findings.append(f)
    return findings
