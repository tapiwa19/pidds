"""
PIDDS - SNMP Protocol Parser
Detects: community string brute force, network enumeration,
         unauthorized MIB walking, configuration disclosure.
SNMP v1/v2c use cleartext community strings — trivial to intercept.
"""

import re
from typing import Optional

from capture.core.base_parser import BaseParser
from capture.core.session import (
    NetworkSession, Protocol, EventType, RiskLevel
)

# Default/common community strings attackers try first
DEFAULT_COMMUNITY_STRINGS = {
    "public", "private", "community", "manager",
    "admin", "administrator", "snmp", "default",
    "guest", "read", "write", "monitor",
}

# OIDs that indicate sensitive enumeration
SENSITIVE_OIDS = [
    "1.3.6.1.2.1.1",       # System info
    "1.3.6.1.2.1.4.34",    # IP addresses
    "1.3.6.1.2.1.2.2",     # Network interfaces
    "1.3.6.1.4.1",         # Enterprise/vendor specific
    "1.3.6.1.6.3.18",      # SNMP community strings (SNMPv3)
]

SNMP_VERSIONS = {1: "v1", 2: "v2c", 3: "v3"}


class SNMPParser(BaseParser):
    """
    Parses SNMP session data.
    SNMP enumeration is a classic recon step — attackers map
    your entire network topology before moving to exploitation.
    Default community strings being tried = immediate HIGH risk.
    """

    _failure_counts:        dict[str, int] = {}
    _enumeration_counts:    dict[str, int] = {}
    _tried_strings:         dict[str, set] = {}

    BRUTE_FORCE_THRESHOLD   = 5
    ENUM_OID_THRESHOLD      = 10    # many OID requests = MIB walking

    def __init__(self, dest_ip: str, dest_port: int = 161):
        super().__init__(dest_ip, dest_port)

    def parse(
        self,
        raw_data:           bytes,
        source_ip:          str,
        source_port:        int,
        success:            bool            = False,
        community_string:   Optional[str]   = None,
        snmp_version:       int             = 2,
        oid_requested:      Optional[str]   = None,
        oid_count:          int             = 1,
        is_write:           bool            = False,
        bytes_sent:         int             = 0,
        bytes_received:     int             = 0,
        duration_ms:        int             = 0,
    ) -> NetworkSession:

        session = NetworkSession(
            source_ip       = source_ip,
            dest_ip         = self.dest_ip,
            source_port     = source_port,
            dest_port       = self.dest_port,
            protocol        = Protocol.SNMP,
            success         = success,
            bytes_sent      = bytes_sent,
            bytes_received  = bytes_received,
            duration_ms     = duration_ms,
        )

        is_default_community    = self._is_default_community(community_string)
        is_sensitive_oid        = self._is_sensitive_oid(oid_requested)
        is_mib_walking          = oid_count >= self.ENUM_OID_THRESHOLD

        # Track community strings tried per IP
        if community_string and source_ip:
            if source_ip not in SNMPParser._tried_strings:
                SNMPParser._tried_strings[source_ip] = set()
            SNMPParser._tried_strings[source_ip].add(community_string.lower())

        strings_tried   = len(SNMPParser._tried_strings.get(source_ip, set()))
        cleartext_risk  = snmp_version < 3  # v1 and v2c are cleartext

        if oid_count > 0:
            SNMPParser._enumeration_counts[source_ip] = (
                SNMPParser._enumeration_counts.get(source_ip, 0) + oid_count
            )

        total_oids = SNMPParser._enumeration_counts.get(source_ip, 0)

        session.metadata.update({
            "snmp_version":         SNMP_VERSIONS.get(snmp_version, "unknown"),
            "community_string":     "***",          # never log cleartext
            "is_default_community": is_default_community,
            "is_sensitive_oid":     is_sensitive_oid,
            "is_mib_walking":       is_mib_walking,
            "is_write_operation":   is_write,
            "strings_tried":        strings_tried,
            "total_oids_requested": total_oids,
            "cleartext_risk":       cleartext_risk,
        })

        session.event_type = self._classify_event(
            source_ip, success, is_default_community,
            is_mib_walking, is_write, strings_tried
        )

        session.risk_level = self._assess_risk(
            session.event_type, is_default_community,
            is_sensitive_oid, is_write, cleartext_risk, strings_tried
        )

        return session

    def _classify_event(
        self,
        source_ip:              str,
        success:                bool,
        is_default_community:   bool,
        is_mib_walking:         bool,
        is_write:               bool,
        strings_tried:          int,
    ) -> EventType:

        if is_write and success:
            return EventType.COMMAND_EXECUTED   # SNMP write = config change

        if is_mib_walking:
            return EventType.PORT_SCAN          # full network enumeration

        if strings_tried >= self.BRUTE_FORCE_THRESHOLD:
            if success:
                return EventType.CREDENTIAL_STUFFING
            return EventType.BRUTE_FORCE

        if success and is_default_community:
            return EventType.AUTH_SUCCESS       # succeeded with default = bad config

        if not success:
            SNMPParser._failure_counts[source_ip] = (
                SNMPParser._failure_counts.get(source_ip, 0) + 1
            )
            return EventType.AUTH_FAILURE

        return EventType.DATA_TRANSFER  # normal successful SNMP read

    def _assess_risk(
        self,
        event_type:             EventType,
        is_default_community:   bool,
        is_sensitive_oid:       bool,
        is_write:               bool,
        cleartext_risk:         bool,
        strings_tried:          int,
    ) -> RiskLevel:

        if event_type == EventType.COMMAND_EXECUTED:
            return RiskLevel.CRITICAL   # write operation succeeded

        if event_type == EventType.CREDENTIAL_STUFFING:
            return RiskLevel.CRITICAL

        if event_type == EventType.BRUTE_FORCE:
            return RiskLevel.HIGH

        if event_type == EventType.PORT_SCAN:
            return RiskLevel.HIGH

        if is_default_community and event_type == EventType.AUTH_SUCCESS:
            return RiskLevel.HIGH       # default community string working = misconfiguration

        if is_sensitive_oid:
            return RiskLevel.MEDIUM

        if cleartext_risk:
            return RiskLevel.LOW        # v1/v2c always carries some risk

        return RiskLevel.LOW

    def _is_default_community(self, community: Optional[str]) -> bool:
        if not community:
            return False
        return community.lower() in DEFAULT_COMMUNITY_STRINGS

    def _is_sensitive_oid(self, oid: Optional[str]) -> bool:
        if not oid:
            return False
        return any(oid.startswith(sensitive) for sensitive in SENSITIVE_OIDS)

    @classmethod
    def reset_state(cls) -> None:
        cls._failure_counts.clear()
        cls._enumeration_counts.clear()
        cls._tried_strings.clear()