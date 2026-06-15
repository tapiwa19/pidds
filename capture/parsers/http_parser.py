"""
PIDDS - HTTP/HTTPS Protocol Parser
Detects: web scanning, directory traversal, SQLi, XSS,
         command injection via URL, credential brute force,
         vulnerability scanning tool signatures.
"""

import re
from typing import Optional
from urllib.parse import urlparse, parse_qs, unquote

from capture.core.base_parser import BaseParser
from capture.core.session import (
    NetworkSession, Protocol, EventType, RiskLevel
)

# Scanner user agent signatures
SCANNER_UA = [
    "nikto", "sqlmap", "nmap", "masscan", "zgrab",
    "dirbuster", "gobuster", "wfuzz", "burpsuite",
    "nessus", "openvas", "acunetix", "zap",
    "python-requests", "go-http-client", "curl/",
    "wget/", "scrapy",
]

# SQL injection patterns
SQLI_PATTERNS = [
    r"(\%27)|(\')|(\-\-)|(\%23)|(#)",
    r"((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))",
    r"union.{0,20}select",
    r"select.{0,20}from",
    r"insert.{0,20}into",
    r"drop.{0,20}table",
    r"or\s+1\s*=\s*1",
    r"and\s+1\s*=\s*1",
    r"exec(\s|\+)+(s|x)p\w+",
]

# Directory traversal patterns
TRAVERSAL_PATTERNS = [
    r"\.\./",
    r"\.\.\\",
    r"%2e%2e%2f",
    r"%2e%2e/",
    r"\.\.%2f",
    r"%252e%252e",
    r"/etc/passwd",
    r"/etc/shadow",
    r"c:\\windows",
    r"boot\.ini",
]

# XSS patterns
XSS_PATTERNS = [
    r"<script",
    r"javascript:",
    r"onerror\s*=",
    r"onload\s*=",
    r"alert\s*\(",
    r"document\.cookie",
]

# Common sensitive paths being probed
SENSITIVE_PATHS = [
    "/.env", "/.git", "/wp-admin", "/phpmyadmin",
    "/admin", "/config", "/.htaccess", "/backup",
    "/api/v1/admin", "/.aws/credentials",
]

SQLI_RE     = re.compile("|".join(SQLI_PATTERNS), re.IGNORECASE)
TRAVERSAL_RE = re.compile("|".join(TRAVERSAL_PATTERNS), re.IGNORECASE)
XSS_RE      = re.compile("|".join(XSS_PATTERNS), re.IGNORECASE)


class HTTPParser(BaseParser):
    """
    Parses HTTP/HTTPS request data into NetworkSession objects.
    Works on request metadata — method, path, headers, body.
    """

    _request_counts:    dict[str, int] = {}
    _path_counts:       dict[str, set] = {}

    SCAN_REQUEST_THRESHOLD  = 50    # requests per session = scanning
    PATH_DIVERSITY_THRESHOLD = 20   # unique paths = directory enumeration

    def __init__(self, dest_ip: str, dest_port: int = 80, https: bool = False):
        super().__init__(dest_ip, dest_port)
        self.https = https

    def parse(
        self,
        raw_data:       bytes,
        source_ip:      str,
        source_port:    int,
        method:         str             = "GET",
        path:           str             = "/",
        user_agent:     str             = "",
        status_code:    int             = 200,
        bytes_sent:     int             = 0,
        bytes_received: int             = 0,
        duration_ms:    int             = 0,
        body:           str             = "",
    ) -> NetworkSession:

        session = NetworkSession(
            source_ip       = source_ip,
            dest_ip         = self.dest_ip,
            source_port     = source_port,
            dest_port       = self.dest_port,
            protocol        = Protocol.HTTPS if self.https else Protocol.HTTP,
            success         = 200 <= status_code < 400,
            bytes_sent      = bytes_sent,
            bytes_received  = bytes_received,
            duration_ms     = duration_ms,
        )

        # Decode URL encoding for accurate pattern matching
        decoded_path = unquote(path)
        full_payload = f"{decoded_path} {body}"

        scanner_ua      = self._detect_scanner_ua(user_agent)
        sqli_detected   = bool(SQLI_RE.search(full_payload))
        traversal       = bool(TRAVERSAL_RE.search(full_payload))
        xss_detected    = bool(XSS_RE.search(full_payload))
        sensitive_path  = any(p in decoded_path for p in SENSITIVE_PATHS)

        # Track request and path diversity per IP
        self._request_counts[source_ip] = (
            self._request_counts.get(source_ip, 0) + 1
        )
        if source_ip not in self._path_counts:
            self._path_counts[source_ip] = set()
        self._path_counts[source_ip].add(decoded_path)

        request_count   = self._request_counts[source_ip]
        path_diversity  = len(self._path_counts[source_ip])

        session.metadata.update({
            "method":           method,
            "path":             path,
            "status_code":      status_code,
            "user_agent":       user_agent,
            "scanner_ua":       scanner_ua,
            "sqli_detected":    sqli_detected,
            "traversal":        traversal,
            "xss_detected":     xss_detected,
            "sensitive_path":   sensitive_path,
            "request_count":    request_count,
            "path_diversity":   path_diversity,
        })

        session.event_type = self._classify_event(
            sqli_detected, traversal, xss_detected,
            scanner_ua, sensitive_path,
            request_count, path_diversity, status_code
        )

        session.risk_level = self._assess_risk(
            session.event_type, sqli_detected,
            traversal, xss_detected, scanner_ua
        )

        return session

    def _classify_event(
        self,
        sqli:           bool,
        traversal:      bool,
        xss:            bool,
        scanner_ua:     bool,
        sensitive_path: bool,
        request_count:  int,
        path_diversity: int,
        status_code:    int,
    ) -> EventType:

        if sqli or traversal or xss:
            return EventType.COMMAND_EXECUTED

        if scanner_ua or path_diversity >= self.PATH_DIVERSITY_THRESHOLD:
            return EventType.PORT_SCAN  # web enumeration

        if sensitive_path:
            return EventType.SERVICE_PROBE

        if request_count >= self.SCAN_REQUEST_THRESHOLD:
            return EventType.PORT_SCAN

        if status_code == 401 or status_code == 403:
            return EventType.AUTH_FAILURE

        return EventType.CONNECTION_OPEN

    def _assess_risk(
        self,
        event_type:     EventType,
        sqli:           bool,
        traversal:      bool,
        xss:            bool,
        scanner_ua:     bool,
    ) -> RiskLevel:

        if sqli or traversal:
            return RiskLevel.CRITICAL

        if xss:
            return RiskLevel.HIGH

        if event_type == EventType.PORT_SCAN:
            return RiskLevel.HIGH if scanner_ua else RiskLevel.MEDIUM

        if event_type == EventType.SERVICE_PROBE:
            return RiskLevel.MEDIUM

        return RiskLevel.LOW

    def _detect_scanner_ua(self, user_agent: str) -> bool:
        ua_lower = user_agent.lower()
        return any(sig in ua_lower for sig in SCANNER_UA)

    @classmethod
    def reset_state(cls) -> None:
        cls._request_counts.clear()
        cls._path_counts.clear()