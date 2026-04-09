import csv
import json
import os
import socket
from datetime import datetime
from typing import List

from models.finding import Finding


SEVERITY_RANK = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1
}

STATUS_RANK = {
    "FAIL": 3,
    "ERROR": 2,
    "WARNING": 1,
    "PASS": 0
}


def generate_summary(findings: List[Finding]) -> dict:
    summary = {
        "total_checks": len(findings),
        "pass": 0,
        "warning": 0,
        "fail": 0,
        "error": 0
    }

    for finding in findings:
        if finding.status == "PASS":
            summary["pass"] += 1
        elif finding.status == "WARNING":
            summary["warning"] += 1
        elif finding.status == "FAIL":
            summary["fail"] += 1
        elif finding.status == "ERROR":
            summary["error"] += 1

    return summary


def calculate_overall_risk(summary: dict) -> str:
    if summary["fail"] > 0:
        return "HIGH"
    if summary["warning"] > 0 or summary["error"] > 0:
        return "MEDIUM"
    return "LOW"


def generate_top_fixes(findings: List[Finding], limit: int = 5) -> list:
    actionable_statuses = {"FAIL", "ERROR", "WARNING"}

    actionable_findings = [
        finding for finding in findings
        if finding.status in actionable_statuses
    ]

    sorted_findings = sorted(
        actionable_findings,
        key=lambda f: (
            STATUS_RANK.get(f.status, 0),
            SEVERITY_RANK.get(f.severity, 0)
        ),
        reverse=True
    )

    top_fixes = []
    for finding in sorted_findings[:limit]:
        top_fixes.append({
            "check_id": finding.check_id,
            "name": finding.name,
            "status": finding.status,
            "severity": finding.severity,
            "recommendation": finding.recommendation,
            "business_impact": finding.business_impact
        })

    return top_fixes


def generate_report(findings: List[Finding]) -> dict:
    summary = generate_summary(findings)
    overall_risk = calculate_overall_risk(summary)
    top_fixes = generate_top_fixes(findings)

    return {
        "report_info": {
            "generated_at": datetime.now().isoformat(),
            "hostname": socket.gethostname(),
            "overall_risk": overall_risk
        },
        "summary": summary,
        "top_fixes": top_fixes,
        "findings": [finding.to_dict() for finding in findings]
    }


def save_report(report: dict, output_dir: str = "reports") -> str:
    os.makedirs(output_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"security_report_{timestamp}.json"
    filepath = os.path.join(output_dir, filename)

    with open(filepath, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return filepath


def save_csv_report(findings: List[Finding], output_dir: str = "reports") -> str:
    os.makedirs(output_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"security_report_{timestamp}.csv"
    filepath = os.path.join(output_dir, filename)

    fieldnames = [
        "check_id",
        "name",
        "category",
        "status",
        "severity",
        "description",
        "explanation",
        "business_impact",
        "recommendation",
        "timestamp",
        "evidence"
    ]

    with open(filepath, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for finding in findings:
            finding_dict = finding.to_dict()

            row = {
                "check_id": finding_dict["check_id"],
                "name": finding_dict["name"],
                "category": finding_dict["category"],
                "status": finding_dict["status"],
                "severity": finding_dict["severity"],
                "description": finding_dict["description"],
                "explanation": finding_dict["explanation"],
                "business_impact": finding_dict["business_impact"],
                "recommendation": finding_dict["recommendation"],
                "timestamp": finding_dict["timestamp"],
                "evidence": json.dumps(finding_dict["evidence"])
            }

            writer.writerow(row)

    return filepath