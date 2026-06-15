"""
PIDDS - Telnet Protocol Parser
Detects: cleartext credential exposure, command injection,
         brute force, unauthorized access.
Telnet is inherently insecure — any successful auth is HIGH risk minimum.
"""

import hashlib
import re
from typing import Optional

from capture.core.base_parser import BaseParser
from capture.core.session import (
    NetworkSession, Protocol, EventType, RiskLevel
)

# Telnet negotiation byte sequences
TELNET_IAC      = b"\xff"
TELNET_DO       = b"\xff\xfd"
TELNET_WILL     = b"\xff\xfb"

# Dangerous command patterns — command injection indicators
DANGEROUS_COMMANDS = [
    rb"/etc/passwd", rb"/etc/shadow",
    rb"wget\s+http", rb"curl\s+http",
    rb"chmod\s+[0-7]{3,4}",
    rb"nc\s+-", rb"netcat",
    rb"bash\s+-i", rb"/dev/tcp",
    rb"python\s+-c", rb"perl\s+-e",
    rb"base64\s+--decode",
    rb"rm\s+-rf",
]

DANGEROUS_RE = re.compile(
    b"|".join(DANGEROUS_COMMANDS),
    re.IGNORECASE
)


class TelnetParser(BaseParser):
    """
    Parses Telnet session data.
    Any production system running Telnet is already a red flag.
    We treat every successful Telnet auth as medium risk minimum
    because credentials travel in cleartext.
    """

    _failure_counts:  dict[str, int] = {}
    _command_counts:  dict[str, int] = {}

    BRUTE_FORCE_THRESHOLD = 4

    def __init__(self, dest_ip: str, dest_port: int = 23):
        super().__init__(dest_ip, dest_port)

    def parse(
        self,
        raw_data:       bytes,
        source_ip:      str,
        source_port:    int,
        success:        bool            = False,
        username:       Optional[str]   = None,
        bytes_sent:     int             = 0,
        bytes_received: int             = 0,
        duration_ms:    int             = 0,
    ) -> NetworkSession:

        session = NetworkSession(
            source_ip       = source_ip,
            dest_ip         = self.dest_ip,
            source_port     = source_port,
            dest_port       = self.dest_port,
            protocol        = Protocol.TELNET,
            success         = success,
            bytes_sent      = bytes_sent,
            bytes_received  = bytes_received,
            duration_ms     = duration_ms,
            username        = username,
        )

        if username:
            session.credential_hash = hashlib.sha256(
                username.encode()
            ).hexdigest()[:16]

        dangerous_commands  = self._detect_dangerous_commands(raw_data)
        is_negotiation      = self._is_negotiation_only(raw_data)
        command_count       = len(dangerous_commands)

        session.metadata["dangerous_commands"]  = [c.decode("utf-8", errors="replace") for c in dangerous_commands]
        session.metadata["cleartext_risk"]      = True
        session.metadata["is_negotiation"]      = is_negotiation
        session.metadata["command_count"]       = command_count

        if command_count > 0:
            TelnetParser._command_counts[source_ip] = (
                TelnetParser._command_counts.get(source_ip, 0) + command_count
            )

        session.event_type = self._classify_event(
            source_ip, success, dangerous_commands, is_negotiation
        )

        session.risk_level = self._assess_risk(
            source_ip, session.event_type, dangerous_commands
        )

        return session

    def _classify_event(
        self,
        source_ip:          str,
        success:            bool,
        dangerous_commands: list,
        is_negotiation:     bool,
    ) -> EventType:

        if dangerous_commands:
            return EventType.COMMAND_EXECUTED

        if is_negotiation and not success:
            return EventType.SERVICE_PROBE

        if success:
            failures = TelnetParser._failure_counts.get(source_ip, 0)
            if failures >= self.BRUTE_FORCE_THRESHOLD:
                return EventType.CREDENTIAL_STUFFING
            return EventType.AUTH_SUCCESS

        TelnetParser._failure_counts[source_ip] = (
            TelnetParser._failure_counts.get(source_ip, 0) + 1
        )
        if TelnetParser._failure_counts[source_ip] >= self.BRUTE_FORCE_THRESHOLD:
            return EventType.BRUTE_FORCE

        return EventType.AUTH_FAILURE

    def _assess_risk(
        self,
        source_ip:          str,
        event_type:         EventType,
        dangerous_commands: list,
    ) -> RiskLevel:

        if dangerous_commands:
            return RiskLevel.CRITICAL

        if event_type == EventType.CREDENTIAL_STUFFING:
            return RiskLevel.CRITICAL

        if event_type == EventType.BRUTE_FORCE:
            return RiskLevel.HIGH

        # Telnet success is always at least HIGH — cleartext on wire
        if event_type == EventType.AUTH_SUCCESS:
            return RiskLevel.HIGH

        if event_type == EventType.SERVICE_PROBE:
            return RiskLevel.MEDIUM

        failures = TelnetParser._failure_counts.get(source_ip, 0)
        return RiskLevel.MEDIUM if failures >= 2 else RiskLevel.LOW

    def _detect_dangerous_commands(self, raw_data: bytes) -> list[bytes]:
        if not raw_data:
            return []
        return DANGEROUS_RE.findall(raw_data)

    def _is_negotiation_only(self, raw_data: bytes) -> bool:
        """Pure telnet negotiation with no actual data — likely a probe."""
        if not raw_data:
            return False
        stripped = raw_data.replace(b"\xff", b"").replace(b"\xfd", b"").replace(b"\xfb", b"")
        return len(stripped.strip()) == 0

    @classmethod
    def reset_state(cls) -> None:
        cls._failure_counts.clear()
        cls._command_counts.clear()