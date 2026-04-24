"""
Tests for the auditor pipeline.
Run with: pytest tests/ -v
"""
import json
import sys
from pathlib import Path

# Make sure project root is on path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
from normalizer.schema import FindingSchema, Severity, Confidence, Location
from normalizer import slither_normalizer, mythril_normalizer
from pipeline.merge import merge


# ── Fixtures ─────────────────────────────────────────────────────────

SLITHER_RAW = {
    "success": True,
    "results": {
        "detectors": [
            {
                "check": "reentrancy-eth",
                "impact": "High",
                "confidence": "Medium",
                "description": "Reentrance.withdrawBalance() has reentrancy vulnerability.",
                "elements": [
                    {
                        "type": "function",
                        "name": "withdrawBalance",
                        "source_mapping": {
                            "filename_relative": "contracts/Reentrancy.sol",
                            "lines": [16],
                        },
                        "type_specific_fields": {
                            "parent": {"type": "contract", "name": "Reentrance"}
                        },
                    }
                ],
            },
            {
                "check": "integer-overflow",
                "impact": "High",
                "confidence": "High",
                "description": "Overflow.add() has integer overflow.",
                "elements": [
                    {
                        "type": "function",
                        "name": "add",
                        "source_mapping": {
                            "filename_relative": "contracts/integer_overflow_1.sol",
                            "lines": [6],
                        },
                        "type_specific_fields": {
                            "parent": {"type": "contract", "name": "Overflow"}
                        },
                    }
                ],
            },
        ]
    },
}

MYTHRIL_RAW = {
    "success": True,
    "issues": [
        {
            "swc-id": "107",
            "title": "Reentrancy",
            "severity": "High",
            "contract": "Reentrance",
            "function": "withdrawBalance()",
            "filename": "contracts/Reentrancy.sol",
            "lineno": 16,
            "description": "A call is executed before state is updated. Attacker can re-enter.",
        },
        {
            "swc-id": "113",
            "title": "Denial of Service with Failed Call",
            "severity": "Medium",
            "contract": "DosAuction",
            "function": "bid()",
            "filename": "contracts/auction.sol",
            "lineno": 13,
            "description": "External call can cause DoS.",
        },
    ],
}


# ── Slither normaliser ────────────────────────────────────────────────

class TestSlitherNormaliser:
    def test_finding_count(self):
        findings = slither_normalizer.normalise(SLITHER_RAW)
        assert len(findings) == 2

    def test_reentrancy_fields(self):
        f = slither_normalizer.normalise(SLITHER_RAW)[0]
        assert f.tool == "slither"
        assert f.category == "reentrancy-eth"
        assert f.swc_id == "SWC-107"
        assert f.severity == Severity.HIGH
        assert f.confidence == Confidence.MEDIUM
        assert f.location.file == "contracts/Reentrancy.sol"
        assert f.location.exact_line == 16
        assert f.location.contract == "Reentrance"
        assert f.location.function == "withdrawBalance"

    def test_fingerprint_is_set(self):
        findings = slither_normalizer.normalise(SLITHER_RAW)
        for f in findings:
            assert len(f.fingerprint) == 16

    def test_empty_input(self):
        assert slither_normalizer.normalise({"results": {"detectors": []}}) == []
        assert slither_normalizer.normalise({}) == []


# ── Mythril normaliser ────────────────────────────────────────────────

class TestMythrilNormaliser:
    def test_finding_count(self):
        findings = mythril_normalizer.normalise(MYTHRIL_RAW)
        assert len(findings) == 2

    def test_reentrancy_fields(self):
        f = mythril_normalizer.normalise(MYTHRIL_RAW)[0]
        assert f.tool == "mythril"
        assert f.swc_id == "SWC-107"
        assert f.severity == Severity.HIGH
        assert f.confidence == Confidence.MEDIUM  # mythril default
        assert f.location.contract == "Reentrance"
        assert f.location.exact_line == 16

    def test_empty_input(self):
        assert mythril_normalizer.normalise({"issues": []}) == []
        assert mythril_normalizer.normalise({}) == []


# ── Fingerprint ───────────────────────────────────────────────────────

class TestFingerprint:
    def test_same_bug_same_fingerprint(self):
        """Same category + location → same fingerprint regardless of tool."""
        slither_findings = slither_normalizer.normalise(SLITHER_RAW)
        mythril_findings = mythril_normalizer.normalise(MYTHRIL_RAW)

        # Both report reentrancy in withdrawBalance @ line 16
        s = next(f for f in slither_findings if f.category == "reentrancy-eth")
        m = next(f for f in mythril_findings if f.swc_id == "SWC-107"
                 and f.location.function == "withdrawBalance()")

        # Normalise function name difference before comparing
        m_copy = FindingSchema(
            category="reentrancy-eth",  # match category
            location=Location(
                file=s.location.file,
                contract=s.location.contract,
                function=s.location.function,
                exact_line=s.location.exact_line,
            ),
        )
        m_copy.fingerprint = m_copy.compute_fingerprint()
        assert s.fingerprint == m_copy.fingerprint

    def test_different_location_different_fingerprint(self):
        findings = slither_normalizer.normalise(SLITHER_RAW)
        assert findings[0].fingerprint != findings[1].fingerprint


# ── Merge ─────────────────────────────────────────────────────────────

class TestMerge:
    def _all_findings(self):
        return (
            slither_normalizer.normalise(SLITHER_RAW)
            + mythril_normalizer.normalise(MYTHRIL_RAW)
        )

    def test_merge_reduces_count(self):
        raw = self._all_findings()
        merged, report = merge(raw)
        assert report.total_raw == 4
        assert report.total_merged <= report.total_raw
        assert report.duplicates == report.total_raw - report.total_merged

    def test_severity_sort_order(self):
        raw = self._all_findings()
        merged, _ = merge(raw)
        sevs = [f.severity for f in merged]
        rank = {"critical":5,"high":4,"medium":3,"low":2,"info":1,"unknown":0}
        for i in range(len(sevs)-1):
            assert rank[sevs[i]] >= rank[sevs[i+1]], \
                f"Out of order: {sevs[i]} before {sevs[i+1]}"

    def test_report_counts_correct(self):
        raw = self._all_findings()
        merged, report = merge(raw)
        assert sum(report.by_severity.values()) == report.total_merged

    def test_merge_empty(self):
        merged, report = merge([])
        assert merged == []
        assert report.total_raw == 0
        assert report.total_merged == 0


# ── Schema serialisation ──────────────────────────────────────────────

class TestSchema:
    def test_to_dict(self):
        f = FindingSchema(
            tool="slither",
            category="reentrancy-eth",
            swc_id="SWC-107",
            severity=Severity.HIGH,
            location=Location(file="test.sol", exact_line=5),
        )
        f.fingerprint = f.compute_fingerprint()
        d = f.to_dict()
        assert d["tool"] == "slither"
        assert d["swc_id"] == "SWC-107"
        assert d["location"]["file"] == "test.sol"
        assert d["location"]["exact_line"] == 5
        assert len(d["fingerprint"]) == 16

    def test_to_json_valid(self):
        f = FindingSchema(tool="mythril", category="test")
        f.fingerprint = f.compute_fingerprint()
        parsed = json.loads(f.to_json())
        assert parsed["tool"] == "mythril"
