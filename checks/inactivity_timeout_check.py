import json
from models.finding import Finding
from utils.powershell import run_powershell
from utils.config_loader import load_config


def run_check() -> Finding:
    description = (
        "Checks whether the interactive logon machine inactivity limit is set "
        "to an acceptable value."
    )

    try:
        config = load_config()
        max_timeout = config.get("max_inactivity_timeout_seconds", 900)

        command = """
        $value = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'InactivityTimeoutSecs' -ErrorAction SilentlyContinue

        if ($null -eq $value) {
            [PSCustomObject]@{
                InactivityTimeoutSecs = $null
            } | ConvertTo-Json
        }
        else {
            [PSCustomObject]@{
                InactivityTimeoutSecs = $value.InactivityTimeoutSecs
            } | ConvertTo-Json
        }
        """

        output = run_powershell(command)
        data = json.loads(output)

        timeout_seconds = data.get("InactivityTimeoutSecs")

        evidence = {
            "inactivity_timeout_seconds": timeout_seconds,
            "max_allowed_timeout_seconds": max_timeout
        }

        if timeout_seconds is None:
            return Finding(
                check_id="INACT-001",
                name="Inactivity Timeout",
                category="Access Control",
                status="FAIL",
                severity="HIGH",
                description=description,
                explanation="The interactive logon machine inactivity limit is not configured.",
                evidence=evidence,
                recommendation=(
                    f"Configure the inactivity timeout to {max_timeout} seconds or less."
                ),
                business_impact="If inactivity lock is not configured, unattended sessions may remain accessible and increase the risk of unauthorized use."
            )

        try:
            timeout_seconds = int(timeout_seconds)
            evidence["inactivity_timeout_seconds"] = timeout_seconds
        except (ValueError, TypeError):
            return Finding(
                check_id="INACT-001",
                name="Inactivity Timeout",
                category="Access Control",
                status="WARNING",
                severity="MEDIUM",
                description=description,
                explanation="The inactivity timeout value could not be interpreted as a valid number.",
                evidence=evidence,
                recommendation="Review the inactivity timeout configuration.",
                business_impact="If inactivity timeout settings are unclear or invalid, it becomes harder to confirm that unattended sessions are being locked appropriately."
            )

        if timeout_seconds <= 0:
            return Finding(
                check_id="INACT-001",
                name="Inactivity Timeout",
                category="Access Control",
                status="WARNING",
                severity="MEDIUM",
                description=description,
                explanation="The inactivity timeout is set to zero or an invalid value.",
                evidence=evidence,
                recommendation=(
                    f"Set the inactivity timeout to a positive value of {max_timeout} seconds or less."
                ),
                business_impact="A zero or invalid inactivity timeout may leave sessions accessible for too long and increase the risk of unauthorized use."
            )

        if timeout_seconds <= max_timeout:
            return Finding(
                check_id="INACT-001",
                name="Inactivity Timeout",
                category="Access Control",
                status="PASS",
                severity="LOW",
                description=description,
                explanation=(
                    f"The inactivity timeout is set to {timeout_seconds} seconds, "
                    f"which is within the allowed limit of {max_timeout} seconds."
                ),
                evidence=evidence,
                recommendation="No action required.",
                business_impact="A properly configured inactivity timeout helps reduce the risk of unattended sessions being accessed by unauthorized users."
            )

        return Finding(
            check_id="INACT-001",
            name="Inactivity Timeout",
            category="Access Control",
            status="FAIL",
            severity="HIGH",
            description=description,
            explanation=(
                f"The inactivity timeout is set to {timeout_seconds} seconds, "
                f"which exceeds the allowed limit of {max_timeout} seconds."
            ),
            evidence=evidence,
            recommendation=(
                f"Reduce the inactivity timeout to {max_timeout} seconds or less."
            ),
            business_impact="If sessions stay unlocked for too long, unauthorized users may gain access to the system when it is left unattended."
        )

    except Exception as e:
        return Finding(
            check_id="INACT-001",
            name="Inactivity Timeout",
            category="Access Control",
            status="ERROR",
            severity="MEDIUM",
            description=description,
            explanation="Unable to determine the inactivity timeout setting.",
            evidence={"error_message": str(e)},
            recommendation="Verify PowerShell access, registry access, and configuration, then rerun the check.",
            business_impact="Session lock risk could not be fully assessed because the tool was unable to determine inactivity timeout settings."
        )