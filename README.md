# Smart Contract Auditor Pipeline

Slither + Mythril wrapped as Tool Agents, with a normaliser, merge/dedup step, and SARIF export. Runs in VS Code with one click.

```
contracts/          ← drop your .sol files here
│
├── SlitherAgent    ← subprocess wrapper → normalised findings
├── MythrilAgent    ← subprocess wrapper → normalised findings
│
├── Normalizer      ← maps raw JSON → FindingSchema
├── Merge/Dedup     ← fingerprint-based cross-tool deduplication
├── SARIF Export    ← industry-standard output for VS Code viewer
│
└── reports/        ← generated .sarif + .json files
```

---

## Setup

```bash
# 1. Clone and open in VS Code
git clone https://github.com/crytic/not-so-smart-contracts
cd smart-contract-auditor
code .

# 2. Create a virtual environment
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Install solc (required for live runs)
pip install solc-select
solc-select install 0.4.15
solc-select use 0.4.15
```

---

## Running in VS Code

### Option A — Run Task (simplest)
- Press `Ctrl+Shift+B` (or `Cmd+Shift+B` on Mac)
- Select **"Audit: All Contracts"**
- Output appears in the Terminal panel

### Option B — Debug / F5
- Open `Run and Debug` panel (`Ctrl+Shift+D`)
- Select **"Audit: All Contracts"** from the dropdown
- Press **F5** — you can set breakpoints anywhere

### Option C — Audit the file you're editing
- Open any `.sol` file
- Press `Ctrl+Shift+B` → **"Audit: Current File"**

### Option D — Terminal
```bash
python -m pipeline.auditor contracts/Reentrancy.sol
python -m pipeline.auditor contracts/
```

---

## Reading SARIF results in VS Code

1. Install the **SARIF Viewer** extension (it's in `.vscode/extensions.json`, VS Code will prompt you)
2. After a run, open any file in `reports/*.sarif`
3. VS Code will show inline annotations directly in your `.sol` files

---

## Project Structure

```
smart-contract-auditor/
├── .vscode/
│   ├── tasks.json          ← Ctrl+Shift+B tasks
│   ├── launch.json         ← F5 debug configs
│   ├── settings.json       ← Python path, SARIF association
│   └── extensions.json     ← Recommended extensions
│
├── agents/
│   ├── slither_agent.py    ← Runs slither subprocess, falls back to fixture
│   └── mythril_agent.py    ← Runs myth subprocess, falls back to fixture
│
├── normalizer/
│   ├── schema.py           ← FindingSchema dataclass (canonical format)
│   ├── slither_normalizer.py
│   └── mythril_normalizer.py
│
├── pipeline/
│   ├── auditor.py          ← Main pipeline orchestrator (also the CLI entry)
│   └── merge.py            ← Fingerprint dedup + MergeReport
│
├── sarif/
│   └── exporter.py         ← SARIF 2.1.0 output
│
├── fixtures/raw/
│   ├── slither_output.json ← Real-shaped fixture for offline runs
│   └── mythril_output.json
│
├── contracts/              ← Your .sol files go here
├── reports/                ← Generated .sarif and .json output
├── tests/
│   └── test_pipeline.py
└── requirements.txt
```

---

## How the Normaliser Schema Works

Every finding from any tool becomes:

```json
{
  "tool":         "slither",
  "category":     "reentrancy-eth",
  "rule_id":      "slither/reentrancy-eth",
  "swc_id":       "SWC-107",
  "severity":     "high",
  "severity_raw": "High",
  "confidence":   "medium",
  "message":      "Reentrance.withdrawBalance() sends eth to arbitrary user...",
  "location": {
    "file":       "contracts/Reentrancy.sol",
    "contract":   "Reentrance",
    "function":   "withdrawBalance",
    "exact_line": 16
  },
  "fingerprint":  "a3f2c1d4e5b6a7f8"
}
```

---

## Deduplication Logic

The fingerprint is a SHA-256 hash of `category + file + contract + function + line` — **tool name is excluded on purpose**. So if Slither AND Mythril both flag reentrancy in `withdrawBalance()` at line 16, they hash to the same fingerprint and get merged into one finding with:
- Highest severity kept
- Highest confidence kept  
- Longest/richest message kept
- Tool annotated as `[mythril, slither]`

---

## Fixture Mode vs Live Mode

The agents have a `use_fixture_on_fail=True` flag. When live tool execution fails (e.g. solc not installed, timeout), they automatically fall back to the pre-built fixture JSON in `fixtures/raw/`. This lets you develop and test the pipeline without a working solc.

To force live-only mode:
```python
pipeline = AuditorPipeline(use_fixture_on_fail=False)
```

---

## Adding a New Tool Agent

1. Create `agents/newtool_agent.py` — implement `.run(target) -> list[FindingSchema]`
2. Create `normalizer/newtool_normalizer.py` — implement `normalise(raw) -> list[FindingSchema]`
3. Add it to `AuditorPipeline.__init__` in `pipeline/auditor.py`
4. Add a fixture to `fixtures/raw/newtool_output.json`

That's it. The merge and SARIF steps are tool-agnostic.
