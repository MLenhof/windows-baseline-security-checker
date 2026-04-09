def validate_config(config: dict) -> None:
    required_keys = {
        "approved_local_admins": list,
        "max_inactivity_timeout_seconds": int,
        "min_password_length": int,
        "require_password_complexity": bool,
        "lockout_threshold": int,
        "lockout_duration_minutes": int,
        "lockout_reset_minutes": int,
        "require_automatic_updates": bool,
        "block_usb_storage": bool
    }

    errors = []

    for key, expected_type in required_keys.items():
        if key not in config:
            errors.append(f"Missing required config key: '{key}'")
            continue

        value = config[key]

        if not isinstance(value, expected_type):
            errors.append(
                f"Config key '{key}' must be of type {expected_type.__name__}, "
                f"got {type(value).__name__}"
            )

    # Additional validation rules
    if "approved_local_admins" in config and isinstance(config["approved_local_admins"], list):
        for i, item in enumerate(config["approved_local_admins"]):
            if not isinstance(item, str):
                errors.append(
                    f"approved_local_admins[{i}] must be a string, got {type(item).__name__}"
                )

    numeric_keys_must_be_non_negative = [
        "max_inactivity_timeout_seconds",
        "min_password_length",
        "lockout_threshold",
        "lockout_duration_minutes",
        "lockout_reset_minutes"
    ]

    for key in numeric_keys_must_be_non_negative:
        if key in config and isinstance(config[key], int):
            if config[key] < 0:
                errors.append(f"Config key '{key}' must be non-negative, got {config[key]}")

    if errors:
        raise ValueError("Invalid baseline configuration:\n" + "\n".join(errors))