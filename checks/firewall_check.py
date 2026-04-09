import json
from models.finding import Finding
from utils.powershell import run_powershell


def run_check() -> Finding:
    description = "Checks whether Windows Firewall is enabled for Domain, Private, and Public profiles."

    try:
        command = "Get-NetFirewallProfile | Select-Object Name, Enabled | ConvertTo-Json"
        output = run_powershell(command)

        profiles = json.loads(output)

        if isinstance(profiles, dict):
            profiles = [profiles]

        evidence = {
            "domain_profile": None,
            "private_profile": None,
            "public_profile": None
        }

        for profile in profiles:
            name = profile.get("Name", "").lower()
            raw_enabled = profile.get("Enabled", False)
            enabled = bool(raw_enabled)

            if name == "domain":
                evidence["domain_profile"] = enabled
            elif name == "private":
                evidence["private_profile"] = enabled
            elif name == "public":
                evidence["public_profile"] = enabled

        all_enabled = all(value is True for value in evidence.values())

        if all_enabled:
            return Finding(
                check_id="FW-001",
                name="Windows Firewall Enabled",
                category="Network Security",
                status="PASS",
                severity="LOW",
                description=description,
                explanation="Windows Firewall is enabled for Domain, Private, and Public profiles.",
                evidence=evidence,
                recommendation="No action required.",
                business_impact="An enabled firewall helps reduce exposure to unauthorized network access and limits unnecessary network risk."
            )

        disabled_profiles = [
            profile.replace("_profile", "").title()
            for profile, enabled in evidence.items()
            if enabled is False
        ]

        missing_profiles = [
            profile.replace("_profile", "").title()
            for profile, enabled in evidence.items()
            if enabled is None
        ]

        explanation_parts = []

        if disabled_profiles:
            explanation_parts.append(
                f"Windows Firewall is disabled for: {', '.join(disabled_profiles)}."
            )

        if missing_profiles:
            explanation_parts.append(
                f"Could not determine status for: {', '.join(missing_profiles)}."
            )

        explanation = " ".join(explanation_parts) if explanation_parts else \
            "Firewall status could not be fully verified."

        return Finding(
            check_id="FW-001",
            name="Windows Firewall Enabled",
            category="Network Security",
            status="FAIL" if disabled_profiles else "WARNING",
            severity="HIGH" if disabled_profiles else "MEDIUM",
            description=description,
            explanation=explanation,
            evidence=evidence,
            recommendation="Enable Windows Firewall for all network profiles.",
            business_impact=(
                "If the firewall is disabled or only partially enabled, the system may be more exposed "
                "to unauthorized network traffic and unnecessary attack surface."
            )
        )

    except Exception as e:
        return Finding(
            check_id="FW-001",
            name="Windows Firewall Enabled",
            category="Network Security",
            status="ERROR",
            severity="MEDIUM",
            description=description,
            explanation="Unable to retrieve Windows Firewall status.",
            evidence={"error_message": str(e)},
            recommendation="Verify PowerShell access and permissions, then rerun the check.",
            business_impact="Network exposure could not be fully assessed because the tool was unable to determine firewall status."
        )