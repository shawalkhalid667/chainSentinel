"""
Mythril Tool Agent
==================
Runs `myth analyze <target> -o json` as a subprocess.
Falls back to fixture JSON when solc is unavailable.
"""
from __future__ import annotations
import json, logging, shutil, subprocess
from pathlib import Path
from normalizer.schema import FindingSchema
from normalizer import mythril_normalizer

log = logging.getLogger(__name__)
FIXTURE = Path(__file__).parent.parent / "fixtures/raw/mythril_output.json"


class MythrilAgent:
    name = "mythril"

    def __init__(
        self,
        timeout: int = 300,          # myth is slow — symbolic execution
        tx_count: int = 3,
        extra_args: list[str] | None = None,
        use_fixture_on_fail: bool = True,
    ):
        self.timeout             = timeout
        self.tx_count            = tx_count
        self.extra_args          = extra_args or []
        self.use_fixture_on_fail = use_fixture_on_fail
        self._bin                = shutil.which("myth")

    def is_available(self) -> bool:
        return self._bin is not None

    # ------------------------------------------------------------------
    def run(self, target: str | Path) -> list[FindingSchema]:
        """Run Mythril on *target* and return normalised findings."""
        target = Path(target)
        if not self.is_available():
            log.warning("[mythril] binary not found — skipping")
            return []

        cmd = [
            self._bin, "analyze", str(target),
            "-o", "json",
            "-t", str(self.tx_count),
        ] + self.extra_args

        log.info("[mythril] running: %s", " ".join(cmd))
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
            stdout = result.stdout.strip()
            if stdout:
                raw = json.loads(stdout)
                findings = mythril_normalizer.normalise(raw)
                log.info("[mythril] %d findings from live run", len(findings))
                return findings
            else:
                log.warning("[mythril] no output\nstderr: %s", result.stderr[-500:])
                return self._fallback()

        except subprocess.TimeoutExpired:
            log.error("[mythril] timed out after %ss — try reducing --tx-count", self.timeout)
            return self._fallback()
        except json.JSONDecodeError as exc:
            log.error("[mythril] bad JSON: %s", exc)
            return self._fallback()
        except Exception as exc:
            log.error("[mythril] unexpected error: %s", exc)
            return self._fallback()

    # ------------------------------------------------------------------
    def _fallback(self) -> list[FindingSchema]:
        if not self.use_fixture_on_fail:
            return []
        if not FIXTURE.exists():
            log.warning("[mythril] fixture not found at %s", FIXTURE)
            return []
        log.info("[mythril] using fixture data from %s", FIXTURE)
        raw = json.loads(FIXTURE.read_text())
        findings = mythril_normalizer.normalise(raw)
        for f in findings:
            f.tool = "mythril[fixture]"
        return findings
