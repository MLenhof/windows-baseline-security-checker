import json
from models.finding import Finding
from utils.config_loader import load_config
from utils.powershell import run_powershell


def run_check() -> Finding:
    description = (
        "Checks Windows Update posture, including service state, automatic update policy, "
        "and whether a reboot is pending."
    )

    try:
        config = load_config()
        require_automatic_updates = config.get("require_automatic_updates", True)

        command = r"""
        $wuauserv = Get-Service -Name wuauserv -ErrorAction Stop

        $auRegistryPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
        $noAutoUpdate = $null
        if (Test-Path $auRegistryPath) {
            try {
                $auSettings = Get-ItemProperty -Path $auRegistryPath -Name NoAutoUpdate -ErrorAction Stop
                $noAutoUpdate = $auSettings.NoAutoUpdate
            } catch {
                $noAutoUpdate = $null
            }
        }

        $pendingReboot = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'

        [PSCustomObject]@{
            ServiceStatus = $wuauserv.Status.ToString()
            ServiceStartType = $wuauserv.StartType.ToString()
            NoAutoUpdate = $noAutoUpdate
            PendingReboot = $pendingReboot
        } | ConvertTo-Json
        """

        output = run_powershell(command)
        data = json.loads(output)

        service_status = data.get("ServiceStatus")
        service_start_type = data.get("ServiceStartType")
        no_auto_update = data.get("NoAutoUpdate")
        pending_reboot = data.get("PendingReboot")

        automatic_updates_disabled = (no_auto_update == 1)
        automatic_updates_enabled = not automatic_updates_disabled

        evidence = {
            "windows_update_service_status": service_status,
            "windows_update_service_start_type": service_start_type,
            "no_auto_update_policy": no_auto_update,
            "automatic_updates_enabled": automatic_updates_enabled,
            "pending_reboot": pending_reboot,
            "require_automatic_updates": require_automatic_updates
        }

        issues = []
        warnings = []

        if str(service_start_type).lower() == "disabled":
            issues.append("Windows Update service is disabled.")

        if require_automatic_updates and automatic_updates_disabled:
            issues.append("Automatic Updates are disabled by policy.")

        if pending_reboot is True:
            warnings.append("A reboot is pending after Windows Update activity.")

        if issues:
            return Finding(
                check_id="WU-001",
                name="Windows Update Posture",
                category="System Hardening",
                status="FAIL",
                severity="HIGH",
                description=description,
                explanation=" ".join(issues + warnings),
                evidence=evidence,
                recommendation=(
                    "Enable Windows Update service and automatic updates, then complete any pending reboot if applicable."
                ),
                business_impact="Weak update posture can increase the risk of known vulnerabilities remaining exposed on the system."
            )

        if warnings:
            return Finding(
                check_id="WU-001",
                name="Windows Update Posture",
                category="System Hardening",
                status="WARNING",
                severity="MEDIUM",
                description=description,
                explanation=" ".join(warnings),
                evidence=evidence,
                recommendation="Complete the pending reboot and verify update posture.",
                business_impact="If updates are waiting on a reboot, security fixes may not be fully applied yet."
            )

        return Finding(
            check_id="WU-001",
            name="Windows Update Posture",
            category="System Hardening",
            status="PASS",
            severity="LOW",
            description=description,
            explanation="Windows Update service is not disabled, automatic updates are not disabled by policy, and no pending reboot was detected.",
            evidence=evidence,
            recommendation="No action required.",
            business_impact="A healthy update posture helps reduce the risk of known vulnerabilities remaining unpatched."
        )

    except Exception as e:
        return Finding(
            check_id="WU-001",
            name="Windows Update Posture",
            category="System Hardening",
            status="ERROR",
            severity="MEDIUM",
            description=description,
            explanation="Unable to determine Windows Update posture.",
            evidence={"error_message": str(e)},
            recommendation="Verify PowerShell access, service visibility, and registry access, then rerun the check.",
            business_impact="Patch management risk could not be fully assessed because the tool was unable to determine Windows Update posture."
        )