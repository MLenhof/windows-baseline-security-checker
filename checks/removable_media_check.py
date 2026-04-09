import json
from models.finding import Finding
from utils.config_loader import load_config
from utils.powershell import run_powershell


def run_check() -> Finding:
    description = "Checks whether USB mass storage is blocked based on the USBSTOR service configuration."

    try:
        config = load_config()
        block_usb_storage = config.get("block_usb_storage", True)

        command = r"""
        $usbStor = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' -Name 'Start' -ErrorAction Stop

        [PSCustomObject]@{
            USBSTORStart = $usbStor.Start
        } | ConvertTo-Json
        """

        output = run_powershell(command)
        data = json.loads(output)

        start_value = data.get("USBSTORStart")

        usb_storage_blocked = (start_value == 4)
        usb_storage_allowed = (start_value in [2, 3])

        evidence = {
            "usbstor_start_value": start_value,
            "usb_storage_blocked": usb_storage_blocked,
            "block_usb_storage_required": block_usb_storage
        }

        if block_usb_storage:
            if usb_storage_blocked:
                return Finding(
                    check_id="USB-001",
                    name="Removable Media Restrictions",
                    category="System Hardening",
                    status="PASS",
                    severity="LOW",
                    description=description,
                    explanation="USB mass storage appears to be blocked because USBSTOR is disabled.",
                    business_impact="Blocking USB storage helps reduce the risk of malware introduction and unauthorized copying of sensitive data.",
                    evidence=evidence,
                    recommendation="No action required."
                )

            if usb_storage_allowed:
                return Finding(
                    check_id="USB-001",
                    name="Removable Media Restrictions",
                    category="System Hardening",
                    status="FAIL",
                    severity="HIGH",
                    description=description,
                    explanation="USB mass storage does not appear to be blocked. USBSTOR is not disabled.",
                    business_impact="Allowing USB storage increases the risk of malware introduction and unauthorized transfer of sensitive data.",
                    evidence=evidence,
                    recommendation="Disable USB mass storage access if removable media should be restricted in this environment."
                )

        else:
            if usb_storage_allowed:
                return Finding(
                    check_id="USB-001",
                    name="Removable Media Restrictions",
                    category="System Hardening",
                    status="PASS",
                    severity="LOW",
                    description=description,
                    explanation="USB mass storage is not blocked, which matches the current baseline.",
                    business_impact="USB storage access is currently allowed based on the selected baseline, so this setting does not represent a policy gap for this environment.",
                    evidence=evidence,
                    recommendation="No action required."
                )

            if usb_storage_blocked:
                return Finding(
                    check_id="USB-001",
                    name="Removable Media Restrictions",
                    category="System Hardening",
                    status="WARNING",
                    severity="MEDIUM",
                    description=description,
                    explanation="USB mass storage appears to be blocked, which is more restrictive than the current baseline.",
                    business_impact="Unclear or unexpected USB storage settings can make removable media risk harder to assess and may indicate inconsistent device control policy.",
                    evidence=evidence,
                    recommendation="Review whether removable media restrictions are intended for this system."
                )

        return Finding(
            check_id="USB-001",
            name="Removable Media Restrictions",
            category="System Hardening",
            status="WARNING",
            severity="MEDIUM",
            description=description,
            explanation=f"USBSTOR start value '{start_value}' could not be cleanly classified.",
            business_impact="Unclear or unexpected USB storage settings can make removable media risk harder to assess and may indicate inconsistent device control policy.",
            evidence=evidence,
            recommendation="Review USB storage restriction settings manually."
        )

    except Exception as e:
        return Finding(
            check_id="USB-001",
            name="Removable Media Restrictions",
            category="System Hardening",
            status="ERROR",
            severity="MEDIUM",
            description=description,
            explanation="Unable to determine removable media restriction status.",
            business_impact="Removable media risk could not be fully assessed because the tool was unable to determine USB storage restriction status.",
            evidence={"error_message": str(e)},
            recommendation="Verify registry access and permissions, then rerun the check."
        )