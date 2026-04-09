import json
from models.finding import Finding
from utils.powershell import run_powershell


def run_check() -> Finding:
    description = "Checks Microsoft Defender Antivirus and real-time protection status."

    try:
        command = """
        Get-MpComputerStatus |
        Select-Object RealTimeProtectionEnabled, AMServiceEnabled |
        ConvertTo-Json
        """

        output = run_powershell(command)
        data = json.loads(output)

        rtp_enabled = data.get("RealTimeProtectionEnabled")
        av_enabled = data.get("AMServiceEnabled")

        rtp_enabled = bool(rtp_enabled)
        av_enabled = bool(av_enabled)

        evidence = {
            "real_time_protection_enabled": rtp_enabled,
            "antivirus_service_enabled": av_enabled
        }

        if rtp_enabled and av_enabled:
            return Finding(
                check_id="DEF-001",
                name="Microsoft Defender Status",
                category="Endpoint Protection",
                status="PASS",
                severity="LOW",
                description=description,
                explanation="Microsoft Defender is enabled and real-time protection is active.",
                evidence=evidence,
                recommendation="No action required.",
                business_impact="Active endpoint protection helps reduce the risk of malware infection and improves the system's ability to detect malicious activity."
            )

        if not rtp_enabled:
            return Finding(
                check_id="DEF-001",
                name="Microsoft Defender Status",
                category="Endpoint Protection",
                status="FAIL",
                severity="HIGH",
                description=description,
                explanation="Real-time protection is disabled.",
                evidence=evidence,
                recommendation="Enable real-time protection in Microsoft Defender or ensure another endpoint protection solution is active.",
                business_impact="Without active real-time protection, the system may be more vulnerable to malware and other malicious software."
            )

        return Finding(
            check_id="DEF-001",
            name="Microsoft Defender Status",
            category="Endpoint Protection",
            status="WARNING",
            severity="MEDIUM",
            description=description,
            explanation="Microsoft Defender status could not be fully verified.",
            evidence=evidence,
            recommendation="Review antivirus configuration and confirm endpoint protection is active.",
            business_impact="If antivirus status is unclear, it is harder to confirm whether the system is adequately protected against malware."
        )

    except Exception as e:
        return Finding(
            check_id="DEF-001",
            name="Microsoft Defender Status",
            category="Endpoint Protection",
            status="ERROR",
            severity="MEDIUM",
            description=description,
            explanation="Unable to determine Microsoft Defender status.",
            evidence={"error_message": str(e)},
            recommendation="Verify PowerShell access, Defender availability, and permissions, then rerun the check.",
            business_impact="Endpoint protection risk could not be fully assessed because the tool was unable to determine Defender status."
        )