from dataclasses import dataclass, asdict, field
from datetime import datetime
from typing import Dict, Any


VALID_STATUSES = {"PASS", "WARNING", "FAIL", "ERROR"}
VALID_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


@dataclass
class Finding:
    check_id: str
    name: str
    category: str
    status: str
    severity: str
    description: str
    explanation: str
    evidence: Dict[str, Any]
    recommendation: str
    business_impact: str = "Business impact not yet defined."
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def __post_init__(self):
        if self.status not in VALID_STATUSES:
            raise ValueError(f"Invalid status: {self.status}")

        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {self.severity}")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)