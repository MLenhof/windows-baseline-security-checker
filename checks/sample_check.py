from models.finding import Finding


def run_check() -> Finding:
    return Finding(
        check_id="TEST-001",
        name="Sample Check",
        category="Testing",
        status="PASS",
        severity="INFO",
        description="Tests that the finding model and main program work correctly.",
        explanation="Sample check executed successfully.",
        evidence={
            "test_value": True
        },
        recommendation="No action required."
    )