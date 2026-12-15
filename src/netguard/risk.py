"""Rules for services that are risky to leave open, even inside a home network."""

from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


@dataclass(frozen=True)
class RiskRule:
    service: str
    severity: Severity
    reason: str


# Port -> why it is risky. CRITICAL: commonly abused with no password at all, or
# sends passwords in clear text. WARNING: fine if intended, but a frequent target.
RISKY_PORTS = {
    21: RiskRule("ftp", Severity.WARNING, "sends passwords and files unencrypted"),
    23: RiskRule("telnet", Severity.CRITICAL, "unencrypted login; top target of IoT botnets"),
    139: RiskRule("netbios", Severity.WARNING, "old Windows file sharing; a worm target"),
    445: RiskRule("smb", Severity.WARNING, "Windows file sharing; a ransomware target"),
    1433: RiskRule("mssql", Severity.WARNING, "database reachable over the network"),
    2375: RiskRule("docker", Severity.CRITICAL, "open Docker API gives full control of the host"),
    3306: RiskRule("mysql", Severity.WARNING, "database reachable over the network"),
    3389: RiskRule("rdp", Severity.WARNING, "remote desktop; target of password guessing"),
    5432: RiskRule("postgresql", Severity.WARNING, "database reachable over the network"),
    5555: RiskRule("adb", Severity.CRITICAL, "Android debugging gives a shell without a password"),
    5900: RiskRule("vnc", Severity.WARNING, "remote desktop, often with a weak or no password"),
    6379: RiskRule("redis", Severity.CRITICAL, "database that has no password by default"),
    9200: RiskRule("elasticsearch", Severity.CRITICAL, "database that has no password by default"),
    11211: RiskRule("memcached", Severity.CRITICAL, "cache with no authentication"),
    27017: RiskRule("mongodb", Severity.CRITICAL, "database that often runs without a password"),
}

# What `netguard check` scans by default: common services plus every risky port.
DEFAULT_CHECK_PORTS = sorted(
    {22, 25, 53, 80, 110, 143, 443, 554, 1883, 8000, 8080, 8443} | RISKY_PORTS.keys()
)


def assess_port(port: int) -> RiskRule | None:
    """Return the risk rule for an open port, or None if it isn't considered risky."""
    return RISKY_PORTS.get(port)
