# Windows Baseline Checker

## Overview

Windows Baseline Checker is a Python-based Windows security assessment tool that evaluates a system against a configurable security baseline.

The project is designed to assess core workstation and endpoint security controls such as:

- access control
- system hardening
- endpoint protection
- encryption
- update posture

The tool collects system data with PowerShell, evaluates that data against expected policy from a configuration file, and generates structured reports in JSON, CSV, and PDF format.

This project is intentionally built as both:

- a practical baseline security scanner
- a learning project for security engineering and defensive automation

---

## Current Checks

### Access Control
- RDP enabled / NLA required
- Local Administrators group membership
- Guest account disabled
- Inactivity timeout
- Password policy
- Account lockout policy

### System Hardening
- Windows Firewall enabled
- BitLocker protection status
- Windows Update posture
- Removable media restrictions (USB mass storage via USBSTOR)

### Endpoint Protection
- Microsoft Defender status

---

## Project Structure

windows_baseline_checker/

- main.py
- generate_pdf_from_json.py
- requirements.txt
- .gitignore
- README.md

checks/
- firewall_check.py
- rdp_nla_check.py
- local_admins_check.py
- bitlocker_check.py
- guest_account_check.py
- defender_check.py
- inactivity_timeout_check.py
- password_policy_check.py
- account_lockout_check.py
- windows_update_check.py
- removable_media_check.py

config/
- baseline.example.json
- baseline.json (local only)

models/
- finding.py

sample_reports/
- sanitized_security_report.json
- sanitized_security_report.pdf

utils/
- powershell.py
- config_loader.py
- config_validator.py
- report_writer.py
- pdf_report.py

reports/ (generated output, ignored)

---

## Design Approach

- Modular checks (each control isolated)
- Standardized findings
- Config-driven policy
- Multi-format reporting (JSON, CSV, PDF)

---

## Configuration Model

The tool uses config/baseline.json to define expected security posture.

Validation ensures:
- required keys exist
- correct data types
- reasonable values

---

## Report Output

Each scan generates:

- JSON report
- CSV report
- PDF report

The PDF includes:
- Executive summary
- What this means
- Risk snapshot
- Top 5 recommended actions
- Detailed findings

---

## Requirements

- Windows
- Python 3.10+
- PowerShell
- reportlab

Install:

pip install -r requirements.txt

---

## How to Run

python main.py

---

## Generate PDF from Existing JSON

python generate_pdf_from_json.py

---

## Limitations

- Not a full vulnerability scanner
- Some checks require admin
- Update posture != fully patched system
- Local policy may differ from domain policy

---

## Purpose

This project demonstrates:

- baseline security assessment
- structured reporting
- defensive automation
- Windows security evaluation
