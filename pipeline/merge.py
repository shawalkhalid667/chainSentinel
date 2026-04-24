"""
Merge + Deduplication
=====================
Groups findings by fingerprint, merges cross-tool duplicates,
returns severity-sorted unique findings + a MergeReport.
"""
from __future__ import annotations
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Sequence
from normalizer.schema import FindingSchema, Severity, Confidence

_SEV_RANK = {
    Severity.UNKNOWN: 0, Severity.INFO: 1, Severity.LOW: 2,
    Severity.MEDIUM: 3, Severity.HIGH: 4, Severity.CRITICAL: 5,
}
_CONF_RANK = {
    Confidence.UNKNOWN: 0, Confidence.LOW: 1,
    Confidence.MEDIUM: 2, Confidence.HIGH: 3,
}


def _sr(s: str) -> int: return _SEV_RANK.get(s, 0)
def _cr(c: str | None) -> int: return _CONF_RANK.get(c, 0) if c else 0


@dataclass
class MergeReport:
    total_raw:       int            = 0
    total_merged:    int            = 0
    duplicates:      int            = 0
    by_severity:     dict[str, int] = field(default_factory=dict)
    by_tool:         dict[str, int] = field(default_factory=dict)
    cross_tool_hits: list[str]      = field(default_factory=list)

    def summary(self) -> str:
        sev_order = ["critical","high","medium","low","info","unknown"]
        lines = [
            "╔══════════════════════════════╗",
            "║       MERGE REPORT           ║",
            "╚══════════════════════════════╝",
            f"  Raw findings    : {self.total_raw}",
            f"  After dedup     : {self.total_merged}",
            f"  Duplicates      : {self.duplicates}",
            f"  Cross-tool hits : {len(self.cross_tool_hits)}",
            "",
            "  Severity breakdown:",
        ]
        for sev in sev_order:
            n = self.by_severity.get(sev, 0)
            if n:
                bar = "█" * min(n, 20)
                lines.append(f"    {sev:<10}  {bar} {n}")
        lines.append("")
        lines.append("  By tool:")
        for tool, n in sorted(self.by_tool.items()):
            lines.append(f"    {tool:<20} {n}")
        if self.cross_tool_hits:
            lines.append("")
            lines.append("  Cross-tool duplicates (fingerprint):")
            for fp in self.cross_tool_hits[:8]:
                lines.append(f"    {fp}")
            if len(self.cross_tool_hits) > 8:
                lines.append(f"    ... +{len(self.cross_tool_hits)-8} more")
        return "\n".join(lines)


def merge(findings: Sequence[FindingSchema]) -> tuple[list[FindingSchema], MergeReport]:
    """
    Deduplicate findings from multiple tools.

    Rules:
    - Group by fingerprint (category + location hash).
    - Within a group: keep highest severity, highest confidence, longest message.
    - If >1 tool reported the same fingerprint, annotate tool as "[slither, mythril]".
    - Return sorted: critical → high → medium → low → info.
    """
    report = MergeReport(total_raw=len(findings))
    for f in findings:
        report.by_tool[f.tool] = report.by_tool.get(f.tool, 0) + 1

    groups: dict[str, list[FindingSchema]] = defaultdict(list)
    for f in findings:
        fp = f.fingerprint or f.compute_fingerprint()
        groups[fp].append(f)

    merged: list[FindingSchema] = []
    for fp, group in groups.items():
        tools = {f.tool for f in group}
        if len(tools) > 1:
            report.cross_tool_hits.append(fp)

        # Best severity wins
        best = max(group, key=lambda f: _sr(f.severity))
        # Best confidence wins
        best.confidence = max(group, key=lambda f: _cr(f.confidence)).confidence
        # Richest message wins
        best.message = max(group, key=lambda f: len(f.message)).message

        # Annotate merged tool source
        if len(tools) > 1:
            best.tool = "[" + ", ".join(sorted(t.replace("[fixture]","") for t in tools)) + "]"

        merged.append(best)

    merged.sort(key=lambda f: _sr(f.severity), reverse=True)

    report.total_merged = len(merged)
    report.duplicates   = report.total_raw - report.total_merged
    for f in merged:
        report.by_severity[f.severity] = report.by_severity.get(f.severity, 0) + 1

    return merged, report
