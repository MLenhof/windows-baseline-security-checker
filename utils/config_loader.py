import json
from functools import lru_cache
from utils.config_validator import validate_config


@lru_cache(maxsize=None)
def load_config(config_path: str = "config/baseline.json") -> dict:
    with open(config_path, "r", encoding="utf-8") as file:
        config = json.load(file)

    validate_config(config)
    return config