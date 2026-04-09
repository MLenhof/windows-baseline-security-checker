import json

from utils.pdf_report import build_pdf_report
from checks.firewall_check import run_check as firewall_check
from checks.rdp_nla_check import run_check as rdp_nla_check
from checks.local_admins_check import run_check as local_admins_check
from checks.bitlocker_check import run_check as bitlocker_check
from checks.guest_account_check import run_check as guest_account_check
from checks.defender_check import run_check as defender_check
from checks.inactivity_timeout_check import run_check as inactivity_timeout_check
from checks.password_policy_check import run_check as password_policy_check
from checks.account_lockout_check import run_check as account_lockout_check
from checks.windows_update_check import run_check as windows_update_check
from checks.removable_media_check import run_check as removable_media_check

from utils.report_writer import generate_report, save_report, save_csv_report


CHECKS = [
    firewall_check,
    rdp_nla_check,
    local_admins_check,
    bitlocker_check,
    guest_account_check,
    defender_check,
    inactivity_timeout_check,
    password_policy_check,
    account_lockout_check,
    windows_update_check,
    removable_media_check
]


def run_all_checks():
    findings = []

    for check in CHECKS:
        finding = check()
        findings.append(finding)

    return findings


def main():
    try:
        # Validate config ONCE at startup
        from utils.config_loader import load_config
        load_config()

    except Exception as e:
        print("\n[CONFIG ERROR]")
        print(str(e))
        return  # Stop execution immediately

    findings = run_all_checks()

    report = generate_report(findings)
    
    json_report_path = save_report(report)
    csv_report_path = save_csv_report(findings)
    
    pdf_report_path = json_report_path.replace(".json", ".pdf")
    build_pdf_report(report, pdf_report_path)

    print(json.dumps(report, indent=4))
    print(f"\nJSON report saved to: {json_report_path}")
    print(f"CSV report saved to: {csv_report_path}")
    print(f"PDF report saved to: {pdf_report_path}")

if __name__ == "__main__":
    main()