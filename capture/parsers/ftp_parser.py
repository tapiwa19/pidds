"""
PIDDS - FTP Protocol Parser
Detects: anonymous login, brute force, data exfiltration,
         bounce attacks, cleartext credential exposure.
"""

import hashlib
import re
from typing import Optional

from capture.core.base_parser import BaseParser
from capture.core.session import (
    NetworkSession, Protocol, EventType, RiskLevel
)

# FTP response codes
FTP_AUTH_OK         = 230   # Login successful
FTP_AUTH_FAIL       = 530   # Login incorrect
FTP_ANONYMOUS_OK    = 230   # Anonymous login also returns 230
FTP_DATA_OPEN       = 150   # File transfer starting
FTP_TRANSFER_OK     = 226   # Transfer complete
FTP_BOUNCE_PORT     = 200   # PORT command accepted (bounce attack vector)

# Pattern to extract FTP response code
FTP_RESPONSE_RE = re.compile(rb"^(\d{3})\s")

# Pattern to detect PORT command (used in FTP bounce attacks)
FTP_PORT_RE = re.compile(rb"PORT\s+(\d+,\d+,\d+,\d+,\d+,\d+)", re.IGNORECASE)

# Anonymous usernames
ANONYMOUS_USERS = {"anonymous", "ftp", "guest", "anon"}


class FTPParser(BaseParser):
    """
    Parses FTP session data into NetworkSession objects.
    FTP is cleartext — every credential is exposed on the wire.
    We flag that as an inherent risk on every successful auth.
    """

    _failure_counts: dict[str, int] = {}
    _transfer_counts: dict[str, int] = {}

    BRUTE_FORCE_THRESHOLD   = 4
    EXFIL_TRANSFER_THRESHOLD = 10  # many transfers in session = exfil signal

    def __init__(self, dest_ip: str, dest_port: int = 21):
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
        transfer_count: int             = 0,
    ) -> NetworkSession:

        session = NetworkSession(
            source_ip       = source_ip,
            dest_ip         = self.dest_ip,
            source_port     = source_port,
            dest_port       = self.dest_port,
            protocol        = Protocol.FTP,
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

        is_anonymous    = username and username.lower() in ANONYMOUS_USERS
        bounce_detected = self._detect_bounce(raw_data)
        response_code   = self._extract_response_code(raw_data)

        session.metadata["is_anonymous"]    = is_anonymous
        session.metadata["bounce_detected"] = bounce_detected
        session.metadata["response_code"]   = response_code
        session.metadata["transfer_count"]  = transfer_count
        session.metadata["cleartext_risk"]  = True  # FTP is always cleartext

        session.event_type = self._classify_event(
            source_ip, success, is_anonymous,
            bounce_detected, transfer_count
        )

        session.risk_level = self._assess_risk(
            source_ip, session.event_type,
            is_anonymous, bounce_detected
        )

        # Track transfers for exfil detection
        if transfer_count > 0:
            FTPParser._transfer_counts[source_ip] = (
                FTPParser._transfer_counts.get(source_ip, 0) + transfer_count
            )

        return session

    def _classify_event(
        self,
        source_ip:      str,
        success:        bool,
        is_anonymous:   bool,
        bounce_detected: bool,
        transfer_count: int,
    ) -> EventType:

        if bounce_detected:
            return EventType.PORT_SCAN

        total_transfers = FTPParser._transfer_counts.get(source_ip, 0) + transfer_count
        if success and total_transfers >= self.EXFIL_TRANSFER_THRESHOLD:
            return EventType.EXFILTRATION

        if success and is_anonymous:
            return EventType.AUTH_SUCCESS  # anonymous but valid — medium risk

        if success:
            failures = FTPParser._failure_counts.get(source_ip, 0)
            if failures >= self.BRUTE_FORCE_THRESHOLD:
                return EventType.CREDENTIAL_STUFFING
            return EventType.AUTH_SUCCESS

        # Failed auth
        FTPParser._failure_counts[source_ip] = (
            FTPParser._failure_counts.get(source_ip, 0) + 1
        )
        if FTPParser._failure_counts[source_ip] >= self.BRUTE_FORCE_THRESHOLD:
            return EventType.BRUTE_FORCE

        return EventType.AUTH_FAILURE

    def _assess_risk(
        self,
        source_ip:      str,
        event_type:     EventType,
        is_anonymous:   bool,
        bounce_detected: bool,
    ) -> RiskLevel:

        if event_type == EventType.EXFILTRATION:
            return RiskLevel.CRITICAL

        if event_type == EventType.CREDENTIAL_STUFFING:
            return RiskLevel.CRITICAL

        if event_type == EventType.BRUTE_FORCE:
            return RiskLevel.HIGH

        if bounce_detected:
            return RiskLevel.HIGH

        if event_type == EventType.AUTH_SUCCESS and is_anonymous:
            return RiskLevel.MEDIUM

        # FTP cleartext is always at least LOW risk even on normal auth
        if event_type == EventType.AUTH_SUCCESS:
            return RiskLevel.MEDIUM  # cleartext credentials exposed

        if event_type == EventType.AUTH_FAILURE:
            failures = FTPParser._failure_counts.get(source_ip, 0)
            return RiskLevel.MEDIUM if failures >= 2 else RiskLevel.LOW

        return RiskLevel.LOW

    def _detect_bounce(self, raw_data: bytes) -> bool:
        """FTP bounce attack uses PORT command to proxy scans through FTP server."""
        return bool(FTP_PORT_RE.search(raw_data))

    def _extract_response_code(self, raw_data: bytes) -> Optional[int]:
        match = FTP_RESPONSE_RE.search(raw_data)
        if match:
            try:
                return int(match.group(1))
            except ValueError:
                return None
        return None

    @classmethod
    def reset_state(cls) -> None:
        cls._failure_counts.clear()
        cls._transfer_counts.clear()