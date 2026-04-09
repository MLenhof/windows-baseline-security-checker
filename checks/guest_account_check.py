import json
from models.finding import Finding
from utils.powershell import run_powershell


def run_check() -> Finding:
    description = "Checks whether the built-in Guest account is disabled."

    try:
        command = """
        Get-LocalUser -Name 'Guest' |
        Select-Object Name, Enabled |
        ConvertTo-Json
        """

        output = run_powershell(command)
        data = json.loads(output)

        guest_name = data.get("Name")
        enabled = data.get("Enabled")

        if isinstance(enabled, int):
            enabled = bool(enabled)

        evidence = {
            "account_name": guest_name,
            "enabled": enabled
        }

        if enabled is False:
            return Finding(
                check_id="GUEST-001",
                name="Guest Account Disabled",
                category="Access Control",
                status="PASS",
                severity="LOW",
                description=description,
                explanation="The built-in Guest account is disabled.",
                evidence=evidence,
                recommendation="No action required.",
                business_impact="Disabling the Guest account reduces the risk of unauthorized access through a default low-control account."
            )

        if enabled is True:
            return Finding(
                check_id="GUEST-001",
                name="Guest Account Disabled",
                category="Access Control",
                status="FAIL",
                severity="HIGH",
                description=description,
                explanation="The built-in Guest account is enabled.",
                evidence=evidence,
                recommendation="Disable the built-in Guest account unless there is a documented and approved business need.",
                business_impact="An enabled Guest account can increase the risk of unauthorized access through a default account with weaker control and oversight."
            )

        return Finding(
            check_id="GUEST-001",
            name="Guest Account Disabled",
            category="Access Control",
            status="WARNING",
            severity="MEDIUM",
            description=description,
            explanation="The Guest account status could not be fully determined.",
            evidence=evidence,
            recommendation="Verify the state of the built-in Guest account.",
            business_impact="If the Guest account state is unclear, it becomes harder to confirm whether default account access risk is properly controlled."
        )

    except Exception as e:
        return Finding(
            check_id="GUEST-001",
            name="Guest Account Disabled",
            category="Access Control",
            status="ERROR",
            severity="MEDIUM",
            description=description,
            explanation="Unable to determine whether the built-in Guest account is disabled.",
            evidence={"error_message": str(e)},
            recommendation="Verify PowerShell access and permissions, then rerun the check.",
            business_impact="Default account access risk could not be fully assessed because the tool was unable to determine the Guest account state."
        )