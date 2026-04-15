from models.finding import Finding
from utils.config_loader import load_config
from utils.powershell import run_powershell


def parse_secedit_value(lines, key):
    for line in lines:
        if line.strip().startswith(f"{key} ="):
            return line.split("=", 1)[1].strip()
    return None


def run_check() -> Finding:
    description = "Checks password policy settings including minimum length and password complexity."

    try:
        config = load_config()
        min_length_required = config.get("min_password_length", 8)
        complexity_required = config.get("require_password_complexity", True)

        command = r"""
        $exportPath = "$env:TEMP\security_policy_export.inf"
        secedit /export /cfg $exportPath | Out-Null
        Get-Content $exportPath
        Remove-Item $exportPath -Force -ErrorAction SilentlyContinue
        """

        output = run_powershell(command)
        lines = output.splitlines()

        min_length_raw = parse_secedit_value(lines, "MinimumPasswordLength")
        complexity_raw = parse_secedit_value(lines, "PasswordComplexity")

        min_length = int(min_length_raw) if min_length_raw is not None else None
        complexity_enabled = bool(int(complexity_raw)) if complexity_raw is not None else None

        evidence = {
            "minimum_password_length": min_length,
            "required_minimum_length": min_length_required,
            "complexity_enabled": complexity_enabled,
            "complexity_required": complexity_required
        }

        issues = []

        if min_length is None:
            issues.append("Minimum password length could not be determined.")
        elif min_length < min_length_required:
            issues.append(
                f"Minimum password length is {min_length}, which is below required {min_length_required}."
            )

        if complexity_required:
            if complexity_enabled is None:
                issues.append("Password complexity setting could not be determined.")
            elif not complexity_enabled:
                issues.append("Password complexity is disabled.")

        if not issues:
            return Finding(
                check_id="PWD-001",
                name="Password Policy",
                category="Access Control",
                status="PASS",
                severity="LOW",
                description=description,
                explanation="Password policy meets minimum length and complexity requirements.",
                business_impact="Strong password settings help reduce the risk of weak credentials being used to access the system.",
                evidence=evidence,
                recommendation="No action required.",
            )

        return Finding(
            check_id="PWD-001",
            name="Password Policy",
            category="Access Control",
            status="FAIL",
            severity="HIGH",
            description=description,
            explanation=" ".join(issues),
            business_impact="Weak password policy increases the risk of unauthorized access through guessable or easily cracked passwords.",
            evidence=evidence,
            recommendation="Update password policy to meet minimum length and complexity requirements.",
        )

    except Exception as e:
        return Finding(
            check_id="PWD-001",
            name="Password Policy",
            category="Access Control",
            status="ERROR",
            severity="MEDIUM",
            description=description,
            explanation="Unable to determine password policy settings.",
            business_impact="Password-related access risk could not be fully assessed because the tool was unable to determine the system's password policy.",
            evidence={"error_message": str(e)},
            recommendation="Verify secedit availability, PowerShell access, and permissions.",

        )