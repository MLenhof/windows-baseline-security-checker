import json
from models.finding import Finding
from utils.powershell import run_powershell
from utils.config_loader import load_config


def run_check() -> Finding:
    description = "Checks membership of the local Administrators group and identifies unexpected admin accounts."

    try:
        config = load_config()
        expected_admin_accounts = {
            account.lower() for account in config.get("approved_local_admins", [])
        }

        command = """
        Get-LocalGroupMember -Group "Administrators" |
        Select-Object Name, ObjectClass |
        ConvertTo-Json
        """

        output = run_powershell(command)
        members = json.loads(output)

        if isinstance(members, dict):
            members = [members]

        admin_members = []
        unexpected_admins = []

        for member in members:
            name = member.get("Name", "").strip()
            object_class = member.get("ObjectClass", "").strip()

            admin_members.append({
                "name": name,
                "object_class": object_class
            })

            short_name = name.split("\\")[-1].lower()

            if short_name not in expected_admin_accounts:
                unexpected_admins.append(name)

        evidence = {
            "total_admin_members": len(admin_members),
            "admin_members": admin_members,
            "approved_local_admins": sorted(expected_admin_accounts),
            "unexpected_admins": unexpected_admins
        }

        if not unexpected_admins:
            return Finding(
                check_id="ADMIN-001",
                name="Local Administrator Accounts",
                category="Access Control",
                status="PASS",
                severity="LOW",
                description=description,
                explanation="No unexpected members were found in the local Administrators group.",
                evidence=evidence,
                recommendation="No action required.",
                business_impact="Restricting administrator access helps reduce the risk of unauthorized system changes and privilege misuse."
            )

        return Finding(
            check_id="ADMIN-001",
            name="Local Administrator Accounts",
            category="Access Control",
            status="WARNING",
            severity="MEDIUM",
            description=description,
            explanation=(
                "Unexpected members were found in the local Administrators group: "
                + ", ".join(unexpected_admins)
            ),
            evidence=evidence,
            recommendation=(
                "Review local Administrators group membership and remove any accounts "
                "that do not require administrative privileges."
            ),
            business_impact="Unexpected administrator accounts increase the risk of unauthorized changes, privilege misuse, and broader compromise if an account is abused."
        )

    except Exception as e:
        return Finding(
            check_id="ADMIN-001",
            name="Local Administrator Accounts",
            category="Access Control",
            status="ERROR",
            severity="MEDIUM",
            description=description,
            explanation="Unable to enumerate members of the local Administrators group.",
            evidence={"error_message": str(e)},
            recommendation="Verify PowerShell access, config file, and permissions, then rerun the check.",
            business_impact="Administrative access risk could not be fully assessed because the tool was unable to determine local administrator membership."
        )