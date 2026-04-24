"""
Auditor Pipeline
================
Orchestrates: SlitherAgent → MythrilAgent → Normalise → Merge → SARIF export.

Usage (from VS Code Run/Debug or terminal):
    python -m pipeline.auditor contracts/Reentrancy.sol
    python -m pipeline.auditor contracts/          # whole directory
"""
from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from datetime import datetime

from agents.slither_agent import SlitherAgent
from agents.mythril_agent import MythrilAgent
from pipeline.merge import merge, MergeReport
from sarif.exporter import export_json
from normalizer.schema import FindingSchema

log = logging.getLogger(__name__)

SEVERITY_EMOJI = {
    "critical": "🔴", "high": "🟠", "medium": "🟡",
    "low": "🔵", "info": "⚪", "unknown": "⚫",
}


class AuditorPipeline:
    """
    The main pipeline. Wire up agents here, call .run(target).

    Pipeline stages:
        1. SlitherAgent.run(target)   → raw Slither findings (normalised)
        2. MythrilAgent.run(target)   → raw Mythril findings (normalised)
        3. merge([...all findings...]) → deduplicated, severity-sorted list
        4. SARIF export               → .sarif file
        5. JSON export                → .json summary
    """

    def __init__(
        self,
        output_dir: str | Path = "reports",
        run_slither: bool = True,
        run_mythril: bool = True,
        solc_version: str | None = None,
        mythril_timeout: int = 300,
        use_fixture_on_fail: bool = True,
    ):
        self.output_dir          = Path(output_dir)
        self.use_fixture_on_fail = use_fixture_on_fail

        self.agents = []
        if run_slither:
            self.agents.append(SlitherAgent(
                solc_version=solc_version,
                use_fixture_on_fail=use_fixture_on_fail,
            ))
        if run_mythril:
            self.agents.append(MythrilAgent(
                timeout=mythril_timeout,
                use_fixture_on_fail=use_fixture_on_fail,
            ))

    # ------------------------------------------------------------------
    def run(self, target: str | Path) -> tuple[list[FindingSchema], MergeReport]:
        target = Path(target)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        print(f"\n{'='*56}")
        print(f"  Smart Contract Auditor Pipeline")
        print(f"  Target : {target}")
        print(f"  Agents : {[a.name for a in self.agents]}")
        print(f"{'='*56}\n")

        # ── Stage 1 & 2: Run all tool agents ──────────────────────────
        all_findings: list[FindingSchema] = []
        for agent in self.agents:
            print(f"▶  Running {agent.name}...")
            findings = agent.run(target)
            print(f"   └─ {len(findings)} raw findings\n")
            all_findings.extend(findings)

        # ── Stage 3: Merge + dedup ────────────────────────────────────
        print("▶  Merging and deduplicating...")
        merged, report = merge(all_findings)
        print(report.summary())
        print()

        # ── Stage 4: Print findings to terminal ───────────────────────
        self._print_findings(merged)

        # ── Stage 5: Write outputs ────────────────────────────────────
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        stem = target.stem if target.is_file() else target.name

        sarif_path  = self.output_dir / f"{stem}_{ts}.sarif"
        json_path   = self.output_dir / f"{stem}_{ts}.json"

        sarif_path.write_text(export_json(merged))
        json_path.write_text(
            json.dumps([f.to_dict() for f in merged], indent=2)
        )

        print(f"\n✅  Reports written to {self.output_dir}/")
        print(f"   SARIF : {sarif_path.name}")
        print(f"   JSON  : {json_path.name}")
        print(f"\n   Open the .sarif file in VS Code with the")
        print(f"   'SARIF Viewer' extension to browse findings.\n")

        return merged, report

    # ------------------------------------------------------------------
    def _print_findings(self, findings: list[FindingSchema]) -> None:
        if not findings:
            print("✅  No findings.")
            return

        print(f"{'─'*56}")
        print(f"  FINDINGS  ({len(findings)} total)")
        print(f"{'─'*56}")
        for i, f in enumerate(findings, 1):
            emoji = SEVERITY_EMOJI.get(f.severity, "⚫")
            loc = f.location
            where = f"{loc.file}:{loc.exact_line}" if loc.file else "(no location)"
            if loc.contract:
                where += f"  [{loc.contract}.{loc.function}]"
            print(f"\n  {i:>3}. {emoji} [{f.severity.upper()}]  {f.category}")
            print(f"       Tool      : {f.tool}")
            if f.swc_id:
                print(f"       SWC       : {f.swc_id}")
            print(f"       Location  : {where}")
            print(f"       Message   : {f.message[:120]}{'...' if len(f.message)>120 else ''}")
            print(f"       Fingerprint: {f.fingerprint}")
        print(f"\n{'─'*56}\n")


# ── CLI entrypoint ─────────────────────────────────────────────────────
if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s  %(name)s  %(message)s",
    )

    if len(sys.argv) < 2:
        print("Usage: python -m pipeline.auditor <target.sol | contracts/>")
        sys.exit(1)

    target = sys.argv[1]

    pipeline = AuditorPipeline(
        output_dir="reports",
        run_slither=True,
        run_mythril=True,
        use_fixture_on_fail=True,   # flip to False once solc is installed
    )
    findings, report = pipeline.run(target)
    sys.exit(0 if not findings else 1)  # non-zero exit = findings found (useful for CI)
