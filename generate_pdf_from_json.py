import json
import os
from utils.pdf_report import build_pdf_report

# --- CONFIG ---
# Name of your sanitized JSON file inside sample_reports
json_filename = "sanitized_security_report.json"
# ----------------

# Build full paths
json_path = os.path.join("sample_reports", json_filename)

# Output PDF will have same name but .pdf
pdf_filename = json_filename.replace(".json", ".pdf")
pdf_path = os.path.join("sample_reports", pdf_filename)

# Load JSON report
with open(json_path, "r", encoding="utf-8") as f:
    report = json.load(f)

# Generate PDF
build_pdf_report(report, pdf_path)

print(f"PDF created successfully:")
print(f"{pdf_path}")