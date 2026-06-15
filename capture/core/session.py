"""
PIDDS - Unified Session Object
Every protocol parser outputs exactly this shape.
This is the data contract for the entire system.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
import uuid


class Protocol(str, Enum):
    SSH     = "ssh"
    TELNET  = "telnet"
    FTP     = "ftp"
    RDP     = "rdp"
    HTTP    = "http"
    HTTPS   = "https"
    SMTP    = "smtp"
    SNMP    = "snmp"
    UNKNOWN = "unknown"


class EventType(str, Enum):
    # Authentication events
    AUTH_ATTEMPT    = "auth_attempt"
    AUTH_SUCCESS    = "auth_success"
    AUTH_FAILURE    = "auth_failure"

    # Connection events
    CONNECTION_OPEN     = "connection_open"
    CONNECTION_CLOSE    = "connection_close"
    CONNECTION_RESET    = "connection_reset"

    # Data events
    DATA_TRANSFER       = "data_transfer"
    COMMAND_EXECUTED    = "command_executed"
    FILE_ACCESS         = "file_access"

    # Scan events
    PORT_SCAN           = "port_scan"
    SERVICE_PROBE       = "service_probe"

    # Anomaly events
    BRUTE_FORCE         = "brute_force"
    CREDENTIAL_STUFFING = "credential_stuffing"
    EXFILTRATION        = "exfiltration"


class RiskLevel(str, Enum):
    UNKNOWN     = "unknown"
    LOW         = "low"
    MEDIUM      = "medium"
    HIGH        = "high"
    CRITICAL    = "critical"


@dataclass
class NetworkSession:
    """
    The single unified object every protocol parser produces.
    Shape never changes — only metadata varies per protocol.
    """

    # Identity
    session_id:         str             = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp:          datetime        = field(default_factory=lambda: datetime.now(timezone.utc))

    # Network
    source_ip:          str             = ""
    dest_ip:            str             = ""
    source_port:        int             = 0
    dest_port:          int             = 0

    # Classification
    protocol:           Protocol        = Protocol.UNKNOWN
    event_type:         EventType       = EventType.CONNECTION_OPEN

    # Outcome
    success:            bool            = False
    duration_ms:        int             = 0
    bytes_sent:         int             = 0
    bytes_received:     int             = 0

    # Auth context
    username:           Optional[str]   = None
    credential_hash:    Optional[str]   = None   # never store plaintext passwords

    # Behavioral signals — filled by feature engine later
    risk_level:         RiskLevel       = RiskLevel.UNKNOWN
    anomaly_score:      float           = 0.0
    kill_chain_stage:   int             = 0       # 0=none, 1=recon, 2=exploit, 3=lateral, 4=exfil
    predicted_next:     Optional[str]   = None

    # Protocol-specific extras — anything that doesn't fit above
    metadata:           dict            = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        d["protocol"]   = self.protocol.value
        d["event_type"] = self.event_type.value
        d["risk_level"] = self.risk_level.value
        return d

    def to_kafka_payload(self) -> dict:
        """Ready to serialize and push to Kafka topic."""
        return self.to_dict()

    def is_suspicious(self) -> bool:
        """Quick flag for immediate alerting without ML scoring."""
        return (
            self.event_type in (
                EventType.AUTH_FAILURE,
                EventType.BRUTE_FORCE,
                EventType.PORT_SCAN,
                EventType.CREDENTIAL_STUFFING,
                EventType.EXFILTRATION,
            )
            or self.anomaly_score > 0.7
            or self.kill_chain_stage >= 2
        )

    def __repr__(self):
        return (
            f"<NetworkSession {self.protocol.value} "
            f"{self.source_ip}:{self.source_port} → "
            f"{self.dest_ip}:{self.dest_port} "
            f"[{self.event_type.value}] "
            f"score={self.anomaly_score:.2f}>"
        )