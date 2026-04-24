"""
Slither Tool Agent
==================
Runs `slither <target> --json <tmp>` as a subprocess.
Falls back to fixture JSON when solc is unavailable (CI / first run without solc).
"""
from __future__ import annotations
import json, logging, shutil, subprocess, tempfile
from pathlib import Path
from normalizer.schema import FindingSchema
from normalizer import slither_normalizer

log = logging.getLogger(__name__)
FIXTURE = Path(__file__).parent.parent / "fixtures/raw/slither_output.json"


class SlitherAgent:
    name = "slither"

    def __init__(
        self,
        timeout: int = 180,
        solc_version: str | None = None,
        extra_args: list[str] | None = None,
        use_fixture_on_fail: bool = True,
    ):
        self.timeout             = timeout
        self.solc_version        = solc_version
        self.extra_args          = extra_args or []
        self.use_fixture_on_fail = use_fixture_on_fail
        self._bin                = shutil.which("slither")

    def is_available(self) -> bool:
        return self._bin is not None

    # ------------------------------------------------------------------
    def run(self, target: str | Path) -> list[FindingSchema]:
        """Run Slither on *target* and return normalised findings."""
        target = Path(target)
        if not self.is_available():
            log.warning("[slither] binary not found — skipping")
            return []

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            out_path = Path(tmp.name)

        cmd = [self._bin, str(target), "--json", str(out_path)]
        if self.solc_version:
            cmd += ["--solc-solcs-select", self.solc_version]
        cmd += self.extra_args

        log.info("[slither] running: %s", " ".join(cmd))
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
            # Slither exits non-zero when it finds issues — that's normal
            if out_path.exists() and out_path.stat().st_size > 0:
                raw = json.loads(out_path.read_text())
                findings = slither_normalizer.normalise(raw)
                log.info("[slither] %d findings from live run", len(findings))
                return findings
            else:
                log.warning("[slither] no JSON output produced\nstderr: %s", result.stderr[-500:])
                return self._fallback()

        except subprocess.TimeoutExpired:
            log.error("[slither] timed out after %ss", self.timeout)
            return self._fallback()
        except Exception as exc:
            log.error("[slither] unexpected error: %s", exc)
            return self._fallback()
        finally:
            out_path.unlink(missing_ok=True)

    # ------------------------------------------------------------------
    def _fallback(self) -> list[FindingSchema]:
        if not self.use_fixture_on_fail:
            return []
        if not FIXTURE.exists():
            log.warning("[slither] fixture not found at %s", FIXTURE)
            return []
        log.info("[slither] using fixture data from %s", FIXTURE)
        raw = json.loads(FIXTURE.read_text())
        findings = slither_normalizer.normalise(raw)
        # Tag as fixture so pipeline knows
        for f in findings:
            f.tool = "slither[fixture]"
        return findings
