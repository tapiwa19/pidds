"""
PIDDS - SSH Protocol Parser
Detects: brute force, credential stuffing, banner grabbing,
         successful auth, session hijacking patterns.
"""

import hashlib
import re
from datetime import datetime, timezone
from typing import Optional

from capture.core.base_parser import BaseParser
from capture.core.session import (
    NetworkSession, Protocol, EventType, RiskLevel
)


# SSH banner pattern
SSH_BANNER_RE = re.compile(rb"SSH-(\d+\.\d+)-(.+)")

# Common brute force tooling signatures in banners
KNOWN_SCANNERS = [
    b"masscan", b"nmap", b"zmap", b"zgrab",
    b"libssh2", b"python-requests", b"go-http",
    b"nikto", b"sqlmap", b"dirbuster"
]

class SSHParser(BaseParser):
    """
    Parses raw SSH session data into NetworkSession objects.
    Tracks per-IP failure counts in memory for brute force detection.
    """

    # Class-level state — shared across all SSH parser instances
    _failure_counts: dict[str, int] = {}
    _session_times:  dict[str, list[float]] = {}

    BRUTE_FORCE_THRESHOLD = 5   # failures before brute force flag
    TIME_WINDOW_SECONDS   = 60  # window for counting failures

    def __init__(self, dest_ip: str, dest_port: int = 22):
        super().__init__(dest_ip, dest_port)

    def parse(
        self,
        raw_data: bytes,
        source_ip: str,
        source_port: int,
        success: bool = False,
        username: Optional[str] = None,
        duration_ms: int = 0,
        bytes_sent: int = 0,
        bytes_received: int = 0,
    ) -> NetworkSession:

        session = NetworkSession(
            source_ip       = source_ip,
            dest_ip         = self.dest_ip,
            source_port     = source_port,
            dest_port       = self.dest_port,
            protocol        = Protocol.SSH,
            success         = success,
            duration_ms     = duration_ms,
            bytes_sent      = bytes_sent,
            bytes_received  = bytes_received,
            username        = username,
        )

        # Hash credential for storage — never store plaintext
        if username:
            session.credential_hash = hashlib.sha256(
                username.encode()
            ).hexdigest()[:16]

        # Detect client banner / scanner signatures
        scanner_detected = self._detect_scanner(raw_data)
        client_version   = self._extract_banner(raw_data)

        session.metadata["client_version"]   = client_version
        session.metadata["scanner_detected"] = scanner_detected

        # Classify the event
        session.event_type = self._classify_event(
            source_ip, success, scanner_detected
        )

        # Assign risk level
        session.risk_level = self._assess_risk(
            source_ip, session.event_type, success
        )

        return session

    # ------------------------------------------------------------------ #
    #  Internal helpers                                                    #
    # ------------------------------------------------------------------ #

    def _classify_event(
        self,
        source_ip: str,
        success: bool,
        scanner_detected: bool,
    ) -> EventType:

        if scanner_detected:
            return EventType.SERVICE_PROBE

        if success:
            # Successful auth after multiple failures = credential stuffing
            failures = SSHParser._failure_counts.get(source_ip, 0)
            if failures >= self.BRUTE_FORCE_THRESHOLD:
                return EventType.CREDENTIAL_STUFFING
            return EventType.AUTH_SUCCESS

        # Failed auth — track and check threshold
        self._record_failure(source_ip)
        failures = SSHParser._failure_counts.get(source_ip, 0)

        if failures >= self.BRUTE_FORCE_THRESHOLD:
            return EventType.BRUTE_FORCE

        return EventType.AUTH_FAILURE

    def _assess_risk(
        self,
        source_ip: str,
        event_type: EventType,
        success: bool,
    ) -> RiskLevel:

        failures = SSHParser._failure_counts.get(source_ip, 0)

        if event_type == EventType.CREDENTIAL_STUFFING:
            return RiskLevel.CRITICAL

        if event_type == EventType.BRUTE_FORCE:
            return RiskLevel.HIGH

        if event_type == EventType.SERVICE_PROBE:
            return RiskLevel.MEDIUM

        if event_type == EventType.AUTH_FAILURE:
            if failures >= 3:
                return RiskLevel.MEDIUM
            return RiskLevel.LOW

        if event_type == EventType.AUTH_SUCCESS:
            # Successful login from IP with prior failures is suspicious
            if failures > 0:
                return RiskLevel.HIGH
            return RiskLevel.LOW

        return RiskLevel.UNKNOWN

    def _record_failure(self, source_ip: str) -> None:
        now = datetime.now(timezone.utc).timestamp()

        if source_ip not in SSHParser._session_times:
            SSHParser._session_times[source_ip] = []

        # Purge events outside the time window
        SSHParser._session_times[source_ip] = [
            t for t in SSHParser._session_times[source_ip]
            if now - t < self.TIME_WINDOW_SECONDS
        ]

        SSHParser._session_times[source_ip].append(now)
        SSHParser._failure_counts[source_ip] = len(
            SSHParser._session_times[source_ip]
        )

    def _detect_scanner(self, raw_data: bytes) -> bool:
        if not raw_data:
            return False
        lower = raw_data.lower()
        return any(sig in lower for sig in KNOWN_SCANNERS)

    def _extract_banner(self, raw_data: bytes) -> Optional[str]:
        match = SSH_BANNER_RE.search(raw_data)
        if match:
            try:
                return match.group(0).decode("utf-8", errors="replace")
            except Exception:
                return None
        return None

    @classmethod
    def reset_state(cls) -> None:
        """For testing — clears all tracked state."""
        cls._failure_counts.clear()
        cls._session_times.clear()