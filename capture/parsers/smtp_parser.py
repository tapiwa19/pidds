"""
PIDDS - SMTP Protocol Parser
Detects: open relay abuse, auth brute force, spam campaigns,
         phishing infrastructure, credential harvesting.
"""

import hashlib
import re
from typing import Optional

from capture.core.base_parser import BaseParser
from capture.core.session import (
    NetworkSession, Protocol, EventType, RiskLevel
)

# SMTP response codes
SMTP_AUTH_OK        = 235
SMTP_AUTH_FAIL      = 535
SMTP_RELAY_DENIED   = 554
SMTP_OK             = 250

# Suspicious sender patterns — disposable/bulk domains
SUSPICIOUS_DOMAINS = [
    "tempmail", "guerrillamail", "mailinator",
    "throwaway", "sharklasers", "yopmail",
]

# High volume threshold — bulk sending indicator
BULK_RECIPIENT_THRESHOLD = 20

SMTP_RESPONSE_RE = re.compile(rb"^(\d{3})\s")
EMAIL_RE = re.compile(r"[\w\.-]+@[\w\.-]+\.\w+")


class SMTPParser(BaseParser):
    """
    Parses SMTP session data.
    Primary focus: relay abuse and auth brute force.
    Open relay = immediate CRITICAL — it means your server
    is being used to send spam/phishing at scale.
    """

    _failure_counts:    dict[str, int] = {}
    _recipient_counts:  dict[str, int] = {}

    BRUTE_FORCE_THRESHOLD = 4

    def __init__(self, dest_ip: str, dest_port: int = 25):
        super().__init__(dest_ip, dest_port)

    def parse(
        self,
        raw_data:           bytes,
        source_ip:          str,
        source_port:        int,
        success:            bool            = False,
        username:           Optional[str]   = None,
        sender:             Optional[str]   = None,
        recipient_count:    int             = 0,
        bytes_sent:         int             = 0,
        bytes_received:     int             = 0,
        duration_ms:        int             = 0,
        relay_attempted:    bool            = False,
    ) -> NetworkSession:

        session = NetworkSession(
            source_ip       = source_ip,
            dest_ip         = self.dest_ip,
            source_port     = source_port,
            dest_port       = self.dest_port,
            protocol        = Protocol.SMTP,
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

        suspicious_sender   = self._detect_suspicious_sender(sender)
        bulk_sending        = recipient_count >= BULK_RECIPIENT_THRESHOLD
        response_code       = self._extract_response_code(raw_data)

        if recipient_count > 0:
            SMTPParser._recipient_counts[source_ip] = (
                SMTPParser._recipient_counts.get(source_ip, 0) + recipient_count
            )

        total_recipients = SMTPParser._recipient_counts.get(source_ip, 0)

        session.metadata.update({
            "sender":               sender,
            "recipient_count":      recipient_count,
            "total_recipients":     total_recipients,
            "relay_attempted":      relay_attempted,
            "suspicious_sender":    suspicious_sender,
            "bulk_sending":         bulk_sending,
            "response_code":        response_code,
        })

        session.event_type = self._classify_event(
            source_ip, success, relay_attempted,
            bulk_sending, suspicious_sender
        )

        session.risk_level = self._assess_risk(
            session.event_type, relay_attempted,
            bulk_sending, suspicious_sender
        )

        return session

    def _classify_event(
        self,
        source_ip:          str,
        success:            bool,
        relay_attempted:    bool,
        bulk_sending:       bool,
        suspicious_sender:  bool,
    ) -> EventType:

        if relay_attempted:
            return EventType.EXFILTRATION  # relay abuse = data leaving your network

        if bulk_sending or suspicious_sender:
            return EventType.DATA_TRANSFER

        if success:
            failures = SMTPParser._failure_counts.get(source_ip, 0)
            if failures >= self.BRUTE_FORCE_THRESHOLD:
                return EventType.CREDENTIAL_STUFFING
            return EventType.AUTH_SUCCESS

        SMTPParser._failure_counts[source_ip] = (
            SMTPParser._failure_counts.get(source_ip, 0) + 1
        )
        if SMTPParser._failure_counts[source_ip] >= self.BRUTE_FORCE_THRESHOLD:
            return EventType.BRUTE_FORCE

        return EventType.AUTH_FAILURE

    def _assess_risk(
        self,
        event_type:         EventType,
        relay_attempted:    bool,
        bulk_sending:       bool,
        suspicious_sender:  bool,
    ) -> RiskLevel:

        if relay_attempted:
            return RiskLevel.CRITICAL

        if event_type == EventType.CREDENTIAL_STUFFING:
            return RiskLevel.CRITICAL

        if event_type == EventType.BRUTE_FORCE:
            return RiskLevel.HIGH

        if bulk_sending:
            return RiskLevel.HIGH

        if suspicious_sender:
            return RiskLevel.MEDIUM

        if event_type == EventType.AUTH_SUCCESS:
            return RiskLevel.LOW

        return RiskLevel.LOW

    def _detect_suspicious_sender(self, sender: Optional[str]) -> bool:
        if not sender:
            return False
        sender_lower = sender.lower()
        return any(d in sender_lower for d in SUSPICIOUS_DOMAINS)

    def _extract_response_code(self, raw_data: bytes) -> Optional[int]:
        match = SMTP_RESPONSE_RE.search(raw_data)
        if match:
            try:
                return int(match.group(1))
            except ValueError:
                return None
        return None

    @classmethod
    def reset_state(cls) -> None:
        cls._failure_counts.clear()
        cls._recipient_counts.clear()