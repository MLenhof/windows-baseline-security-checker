# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Requirements

- Python 3.10+
- Windows OS with PowerShell (required to actually run checks)
- `reportlab` — the only third-party dependency (`pip install -r requirements.txt`)

## Running the Tool

```bash
# Run a full scan (requires Windows + PowerShell + admin for some checks)
python main.py

# Regenerate a PDF from an existing JSON report in sample_reports/
python generate_pdf_from_json.py
```

Reports are written to the `reports/` directory (gitignored), timestamped as `security_report_YYYYMMDD_HHMMSS.json/.csv/.pdf`.

## Configuration

Copy `config/baseline.example.json` to `config/baseline.json` and edit values before running. The tool validates config at startup and exits early with a clear error if it's invalid. `config/baseline.json` is gitignored.

## Architecture

The flow is: `main.py` → loads/validates config → runs all checks → aggregates findings → writes JSON, CSV, and PDF reports.

**`models/finding.py`** — the central data contract. Every check returns exactly one `Finding` dataclass instance. Valid statuses: `PASS`, `WARNING`, `FAIL`, `ERROR`. Valid severities: `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. The `__post_init__` validates these on construction.

**`checks/`** — each file exposes a single `run_check() -> Finding` function. Checks call `run_powershell()`, parse the output, evaluate it against `load_config()` values, and return a `Finding`. Checks never raise — errors are caught and returned as `status="ERROR"` findings. `sample_check.py` is a minimal template.

**`utils/powershell.py`** — thin wrapper around `subprocess` that runs PowerShell with `-NoProfile`. Raises `RuntimeError` on non-zero exit code or empty stdout.

**`utils/config_loader.py` + `utils/config_validator.py`** — load and strictly validate `baseline.json`. All required keys, types, and non-negative constraints are checked; any violation raises `ValueError` with all errors collected.

**`utils/report_writer.py`** — assembles the final report dict from findings, calculates overall risk (`HIGH` if any FAIL, `MEDIUM` if any WARNING/ERROR, else `LOW`), ranks top 5 fixes by status then severity, and saves JSON and CSV.

**`utils/pdf_report.py`** — builds the PDF via `reportlab` from the report dict. Also used standalone via `generate_pdf_from_json.py`.

## Adding a New Check

1. Create `checks/your_check.py` following the pattern in `checks/sample_check.py`.
2. Implement `run_check() -> Finding` — use a unique `check_id`, always catch exceptions and return `status="ERROR"`.
3. Import and add the function to the `CHECKS` list in `main.py`.
4. If the check needs a configurable threshold, add the key to `baseline.example.json` and `config_validator.py`.
