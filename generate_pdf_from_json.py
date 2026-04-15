import json
import os
import sys
from utils.pdf_report import build_pdf_report


def generate_pdf(json_path: str) -> str:
    pdf_path = os.path.splitext(json_path)[0] + ".pdf"

    with open(json_path, "r", encoding="utf-8") as f:
        report = json.load(f)

    build_pdf_report(report, pdf_path)
    return pdf_path


if __name__ == "__main__":
    if len(sys.argv) < 2:
        default_json = os.path.join("sample_reports", "sanitized_security_report.json")
        json_path = default_json
    else:
        json_path = sys.argv[1]

    pdf_path = generate_pdf(json_path)
    print(f"PDF created successfully: {pdf_path}")
