import subprocess


def run_powershell(command: str) -> str:
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True
        )
    except Exception as e:
        raise RuntimeError(f"Failed to launch PowerShell: {e}")

    stdout = completed.stdout.strip()
    stderr = completed.stderr.strip()
    return_code = completed.returncode

    if return_code != 0:
        raise RuntimeError(
            f"PowerShell command failed with return code {return_code}. "
            f"STDERR: {stderr or 'None'}. "
            f"STDOUT: {stdout or 'None'}."
        )

    if not stdout:
        raise RuntimeError(
            f"PowerShell command completed successfully but returned no output. "
            f"STDERR: {stderr or 'None'}."
        )

    return stdout