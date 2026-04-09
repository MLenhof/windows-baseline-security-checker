# Windows Baseline Checker

## Overview

Windows Baseline Checker is a Python-based Windows security assessment tool that evaluates a system against a configurable security baseline.

The project is designed to help assess core workstation and endpoint security controls such as:

- access control
- system hardening
- endpoint protection
- encryption
- update posture

The tool collects system data with PowerShell, evaluates that data against expected policy from a configuration file, and generates structured reports in JSON and CSV format.

This project is intentionally built as both:

- a practical baseline security scanner
- a learning project for security engineering and defensive automation

---

## Current Checks

The tool currently includes the following checks:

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

```text
windows_baseline_checker/
│
├── main.py
├── checks/
│   ├── firewall_check.py
│   ├── rdp_nla_check.py
│   ├── local_admins_check.py
│   ├── bitlocker_check.py
│   ├── guest_account_check.py
│   ├── defender_check.py
│   ├── inactivity_timeout_check.py
│   ├── password_policy_check.py
│   ├── account_lockout_check.py
│   ├── windows_update_check.py
│   └── removable_media_check.py
│
├── config/
│   └── baseline.json
│
├── models/
│   └── finding.py
│
├── utils/
│   ├── powershell.py
│   ├── config_loader.py
│   ├── config_validator.py
│   └── report_writer.py
│
├── reports/
└── README.md