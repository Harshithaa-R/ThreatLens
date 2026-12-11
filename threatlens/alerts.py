"""Common alert format shared by network and auth detectors."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

ORDER = ["low", "medium", "high", "critical"]
BASE_SEVERITY = {
    "Port Scan": "medium", "Brute Force": "medium", "DoS/DDoS": "high", "Web Attack": "high",
    "Anomalous Traffic": "low",
    "SSH Brute Force": "medium", "Password Spraying": "high", "User Enumeration": "low",
    "Possible Account Compromise": "critical", "Root Login Attempts": "medium",
    "Off-Hours Login": "low", "Sudo Shell": "low", "Anomalous Auth Activity": "medium",
}
TECHNIQUES = {  # family -> (id, name). Mappings are approximate; review before claiming.
    "Port Scan": ("T1046", "Network Service Discovery"),
    "Brute Force": ("T1110", "Brute Force"),
    "DoS/DDoS": ("T1498", "Network Denial of Service"),
    "Web Attack": ("T1190", "Exploit Public-Facing Application"),
}


def canonical(label: str) -> str:
    """Map dataset labels (e.g. 'SSH-Patator') to a small set of attack families."""
    l = label.lower()
    if "web attack" in l:
        return "Web Attack"
    if "portscan" in l or "port scan" in l:
        return "Port Scan"
    if "patator" in l or "brute" in l:
        return "Brute Force"
    if "dos" in l:
        return "DoS/DDoS"
    return label


def severity(attack_type: str, count: int) -> str:
    idx = ORDER.index(BASE_SEVERITY.get(attack_type, "medium"))
    if count >= 50:
        idx += 1
    return ORDER[min(idx, len(ORDER) - 1)]


@dataclass
class Alert:
    source: str                # "network" | "auth"
    detector: str              # e.g. "rule:port_scan,random_forest"
    attack_type: str
    severity: str
    entity: str                # attacker IP or user
    count: int
    score: float
    event_time: str            # ISO timestamp
    explanation: str
    technique_id: str | None = None
    technique_name: str | None = None
    details: dict = field(default_factory=dict)
    id: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)
