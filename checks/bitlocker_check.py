import json
from models.finding import Finding
from utils.powershell import run_powershell


def run_check() -> Finding:
    description = "Checks BitLocker protection status for the operating system drive (C:)."

    try:
        command = """
        Get-BitLockerVolume -MountPoint 'C:' |
        Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionPercentage |
        ConvertTo-Json
        """

        output = run_powershell(command)

        if not output.strip():
            raise RuntimeError("No output returned from Get-BitLockerVolume.")

        data = json.loads(output)

        mount_point = data.get("MountPoint")
        volume_status = data.get("VolumeStatus")
        protection_status = data.get("ProtectionStatus")
        encryption_percentage = data.get("EncryptionPercentage")

        evidence = {
            "mount_point": mount_point,
            "volume_status": volume_status,
            "protection_status": protection_status,
            "encryption_percentage": encryption_percentage
        }

        protection_status_str = str(protection_status).strip().lower()

        bitlocker_enabled = protection_status in [1, True] or protection_status_str == "on"
        bitlocker_disabled = protection_status in [0, False] or protection_status_str == "off"

        if bitlocker_enabled:
            return Finding(
                check_id="BL-001",
                name="BitLocker Status",
                category="System Hardening",
                status="PASS",
                severity="LOW",
                description=description,
                explanation="BitLocker protection is enabled on the operating system drive.",
                business_impact="Disk encryption helps protect sensitive data if the device is lost, stolen, or accessed offline.",
                evidence=evidence,
                recommendation="No action required.",
            )

        if bitlocker_disabled:
            return Finding(
                check_id="BL-001",
                name="BitLocker Status",
                category="System Hardening",
                status="FAIL",
                severity="HIGH",
                description=description,
                explanation="BitLocker protection is disabled on the operating system drive.",
                business_impact="Without disk encryption, sensitive data may be accessible if the device is lost, stolen, or its drive is accessed directly.",
                evidence=evidence,
                recommendation="Enable BitLocker protection on the operating system drive.",
            )

        return Finding(
            check_id="BL-001",
            name="BitLocker Status",
            category="System Hardening",
            status="WARNING",
            severity="MEDIUM",
            description=description,
            explanation=(
                "BitLocker status could not be fully classified. "
                f"ProtectionStatus={protection_status}, VolumeStatus={volume_status}."
            ),
            business_impact="If disk protection is incomplete or unclear, sensitive data may not be fully protected in the event of device loss or unauthorized physical access.",
            evidence=evidence,
            recommendation="Review BitLocker configuration and confirm the operating system drive is protected.",
        )

    except Exception as e:
        return Finding(
            check_id="BL-001",
            name="BitLocker Status",
            category="System Hardening",
            status="ERROR",
            severity="MEDIUM",
            description=description,
            explanation="Unable to determine BitLocker status for the operating system drive.",
            business_impact="Data-at-rest protection could not be fully assessed because the tool was unable to determine BitLocker status.",
            evidence={"error_message": str(e)},
            recommendation="Verify BitLocker cmdlet availability, PowerShell access, and permissions, then rerun the check.",
        )