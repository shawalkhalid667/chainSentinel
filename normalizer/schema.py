"""
Canonical finding schema shared across ALL tool agents.

Every agent normalises its raw output into FindingSchema before
the pipeline merges results. This is the single source of truth
for what a "finding" looks like in this system.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    MEDIUM   = "medium"
    LOW      = "low"
    INFO     = "info"
    UNKNOWN  = "unknown"


class Confidence(str, Enum):
    HIGH    = "high"
    MEDIUM  = "medium"
    LOW     = "low"
    UNKNOWN = "unknown"


@dataclass
class Location:
    file:       str           = ""
    contract:   str           = ""
    function:   str           = ""
    exact_line: Optional[int] = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FindingSchema:
    """
    Single normalised vulnerability finding.

    Schema matches the spec:
    {
      "tool":         "slither|mythril",
      "category":     "",
      "rule_id":      "",
      "swc_id":       null,
      "severity":     "",
      "severity_raw": "",
      "confidence":   null,
      "message":      "",
      "location": {
        "file": "", "contract": "", "function": "", "exact_line": null
      },
      "fingerprint":  ""
    }
    """
    tool:         str                = ""
    category:     str                = ""
    rule_id:      str                = ""
    swc_id:       Optional[str]      = None
    severity:     str                = Severity.UNKNOWN
    severity_raw: str                = ""
    confidence:   Optional[str]      = None
    message:      str                = ""
    location:     Location           = field(default_factory=Location)
    fingerprint:  str                = ""

    def compute_fingerprint(self) -> str:
        """
        Stable SHA-256 fingerprint for cross-tool deduplication.
        Keyed on: category + file + contract + function + line.
        Intentionally excludes 'tool' so the same bug found by both
        Slither and Mythril hashes to the same fingerprint.
        """
        parts = "|".join([
            self.category.lower().strip(),
            self.location.file,
            self.location.contract,
            self.location.function,
            str(self.location.exact_line or ""),
        ])
        return hashlib.sha256(parts.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["location"] = self.location.to_dict()
        return d

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
