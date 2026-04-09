from models.finding import Finding
from utils.config_loader import load_config
from utils.powershell import run_powershell


def parse_secedit_value(lines, key):
    for line in lines:
        if line.strip().startswith(f"{key} ="):
            return line.split("=", 1)[1].strip()
    return None


def run_check() -> Finding:
    description = "Checks account lockout policy settings."

    try:
        config = load_config()

        threshold_required = config.get("lockout_threshold", 5)
        duration_required = config.get("lockout_duration_minutes", 15)
        reset_required = config.get("lockout_reset_minutes", 15)

        command = r"""
        secedit /export /cfg "$env:TEMP\security_policy_export.inf" | Out-Null
        Get-Content "$env:TEMP\security_policy_export.inf"
        """

        output = run_powershell(command)
        lines = output.splitlines()

        threshold_raw = parse_secedit_value(lines, "LockoutBadCount")
        duration_raw = parse_secedit_value(lines, "LockoutDuration")
        reset_raw = parse_secedit_value(lines, "ResetLockoutCount")

        threshold = int(threshold_raw) if threshold_raw is not None else None
        duration = int(duration_raw) if duration_raw is not None else None
        reset = int(reset_raw) if reset_raw is not None else None

        evidence = {
            "lockout_threshold": threshold,
            "required_threshold": threshold_required,
            "lockout_duration_minutes": duration,
            "required_duration_minutes": duration_required,
            "reset_lockout_minutes": reset,
            "required_reset_minutes": reset_required
        }

        issues = []

        if threshold is None:
            issues.append("Lockout threshold could not be determined.")
        elif threshold == 0:
            issues.append("Account lockout is disabled (threshold is 0).")
        elif threshold > threshold_required:
            issues.append(
                f"Lockout threshold is {threshold}, which is higher than allowed {threshold_required}."
            )

        if duration is None:
            issues.append("Lockout duration could not be determined.")
        elif duration < duration_required:
            issues.append(
                f"Lockout duration is {duration} minutes, below required {duration_required}."
            )

        if reset is None:
            issues.append("Reset lockout counter value could not be determined.")
        elif reset < reset_required:
            issues.append(
                f"Reset lockout counter is {reset} minutes, below required {reset_required}."
            )

        if not issues:
            return Finding(
                check_id="LOCKOUT-001",
                name="Account Lockout Policy",
                category="Access Control",
                status="PASS",
                severity="LOW",
                description=description,
                explanation="Account lockout policy meets baseline requirements.",
                evidence=evidence,
                recommendation="No action required.",
                business_impact="A strong lockout policy helps reduce the risk of password guessing and brute-force login attempts."
            )

        return Finding(
            check_id="LOCKOUT-001",
            name="Account Lockout Policy",
            category="Access Control",
            status="FAIL",
            severity="HIGH",
            description=description,
            explanation=" ".join(issues),
            evidence=evidence,
            recommendation="Update account lockout policy to meet baseline requirements.",
            business_impact="Weak lockout settings can make it easier for repeated login attempts to succeed and increase the risk of brute-force attacks."
        )

    except Exception as e:
        return Finding(
            check_id="LOCKOUT-001",
            name="Account Lockout Policy",
            category="Access Control",
            status="ERROR",
            severity="MEDIUM",
            description=description,
            explanation="Unable to determine account lockout policy.",
            evidence={"error_message": str(e)},
            recommendation="Verify secedit access and administrative privileges.",
            business_impact="Brute-force protection could not be fully assessed because the tool was unable to determine account lockout policy."
        )