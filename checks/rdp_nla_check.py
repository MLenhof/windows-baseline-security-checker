import json
from models.finding import Finding
from utils.powershell import run_powershell


def run_check() -> Finding:
    description = "Checks whether Remote Desktop is enabled and, if enabled, whether Network Level Authentication (NLA) is required."

    try:
        command = """
        $rdp = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections'
        $nla = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication'

        [PSCustomObject]@{
            fDenyTSConnections = $rdp.fDenyTSConnections
            UserAuthentication = $nla.UserAuthentication
        } | ConvertTo-Json
        """

        output = run_powershell(command)
        data = json.loads(output)

        raw_rdp = data.get("fDenyTSConnections")
        raw_nla = data.get("UserAuthentication")

        rdp_enabled = (raw_rdp == 0)
        nla_required = (raw_nla == 1)

        evidence = {
            "rdp_enabled": rdp_enabled,
            "nla_required": nla_required,
            "raw_fDenyTSConnections": raw_rdp,
            "raw_UserAuthentication": raw_nla
        }

        if not rdp_enabled:
            return Finding(
                check_id="RDP-001",
                name="RDP with NLA",
                category="Access Control",
                status="PASS",
                severity="LOW",
                description=description,
                explanation="Remote Desktop is disabled.",
                business_impact="Remote access exposure is reduced because Remote Desktop is disabled.",
                evidence=evidence,
                recommendation="No action required."
            )

        if rdp_enabled and nla_required:
            return Finding(
                check_id="RDP-001",
                name="RDP with NLA",
                category="Access Control",
                status="PASS",
                severity="LOW",
                description=description,
                explanation="Remote Desktop is enabled and Network Level Authentication is required.",
                business_impact="Remote access is available, but requiring Network Level Authentication helps reduce the risk of unauthorized access.",
                evidence=evidence,
                recommendation="No action required.",
            )

        return Finding(
            check_id="RDP-001",
            name="RDP with NLA",
            category="Access Control",
            status="FAIL",
            severity="HIGH",
            description=description,
            explanation="Remote Desktop is enabled, but Network Level Authentication is not required.",
            business_impact="This increases the risk of unauthorized remote access and makes the system more exposed to remote attacks.",
            evidence=evidence,
            recommendation="Enable Network Level Authentication for Remote Desktop connections, or disable Remote Desktop if it is not needed.",
        )

    except Exception as e:
        return Finding(
            check_id="RDP-001",
            name="RDP with NLA",
            category="Access Control",
            status="ERROR",
            severity="MEDIUM",
            description=description,
            explanation="Unable to determine Remote Desktop or NLA status.",
            business_impact="Remote access risk could not be fully assessed because the tool was unable to determine the system's RDP and NLA settings.",
            evidence={"error_message": str(e)},
            recommendation="Verify registry access and permissions, then rerun the check.",
        )