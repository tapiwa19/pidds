"""
PIDDS - Honeypot Orchestrator
Manages the lifecycle of all honeypot services.
Triggered by the prediction engine — spins up honeypots
on the protocols an attacker is predicted to use next.
"""

import logging
import threading
from datetime import datetime, timezone
from typing import Optional
from capture.core.session import Protocol
from deception.honeypot import HoneypotService, HoneypotSession, DEFAULT_PORTS

logger = logging.getLogger(__name__)


class HoneypotOrchestrator:
    """
    Central manager for all honeypot services.

    When the prediction engine says an attacker is moving
    to FTP next, call deploy(ip, Protocol.FTP) and a
    fake FTP server is live within milliseconds.

    Tracks all attacker interactions across all honeypots.
    """

    def __init__(self, on_capture: Optional[callable] = None):
        self._services:     dict[str, HoneypotService] = {}
        self._sessions:     list[HoneypotSession]      = []
        self._lock          = threading.Lock()
        self.on_capture     = on_capture    # callback when attacker hits honeypot
        self._deployments:  dict[str, list[str]] = {}  # ip -> [protocol keys]

    def deploy(
        self,
        target_ip:  str,
        protocol:   Protocol,
        port:       Optional[int] = None,
    ) -> bool:
        """
        Deploy a honeypot for a specific protocol.
        Called by the deception trigger when prediction fires.
        """
        port    = port or DEFAULT_PORTS.get(protocol, 9999)
        key     = f"{protocol.value}:{port}"

        with self._lock:
            if key in self._services:
                logger.info(f"Honeypot {key} already running")
                return True

            service = HoneypotService(
                protocol    = protocol,
                port        = port,
                on_session  = self._on_session_complete,
            )

            started = service.start()
            if started:
                self._services[key] = service
                if target_ip not in self._deployments:
                    self._deployments[target_ip] = []
                self._deployments[target_ip].append(key)
                logger.warning(
                    f"DECEPTION DEPLOYED: {protocol.value} honeypot on port {port} "
                    f"targeting predicted attack from {target_ip}"
                )
            return started

    def deploy_for_prediction(
        self,
        target_ip:      str,
        next_protocols: list[str],
    ) -> list[str]:
        """
        Deploy honeypots for all protocols predicted for next stage.
        Returns list of successfully deployed protocol keys.
        """
        deployed = []
        for proto_name in next_protocols:
            try:
                protocol = Protocol(proto_name)
                if self.deploy(target_ip, protocol):
                    deployed.append(proto_name)
            except ValueError:
                logger.debug(f"Unknown protocol for honeypot: {proto_name}")
        return deployed

    def teardown(self, protocol: Protocol, port: Optional[int] = None) -> bool:
        """Stop a specific honeypot service."""
        port    = port or DEFAULT_PORTS.get(protocol, 9999)
        key     = f"{protocol.value}:{port}"

        with self._lock:
            if key not in self._services:
                return False
            self._services[key].stop()
            del self._services[key]
            logger.info(f"Honeypot {key} torn down")
            return True

    def teardown_all(self) -> None:
        """Stop all running honeypots."""
        with self._lock:
            for key, service in self._services.items():
                service.stop()
            self._services.clear()
            logger.info("All honeypots stopped")

    def get_captures(self, ip: Optional[str] = None) -> list[dict]:
        """Return all captured sessions, optionally filtered by attacker IP."""
        sessions = self._sessions
        if ip:
            sessions = [s for s in sessions if s.attacker_ip == ip]
        return [s.to_dict() for s in sessions]

    def get_active_honeypots(self) -> list[dict]:
        """Return status of all running honeypots."""
        with self._lock:
            return [
                {
                    "key":              key,
                    "protocol":         svc.protocol.value,
                    "port":             svc.port,
                    "session_count":    svc.session_count,
                    "active_sessions":  len(svc.active_sessions),
                }
                for key, svc in self._services.items()
            ]

    def get_stats(self) -> dict:
        return {
            "active_honeypots":     len(self._services),
            "total_captures":       len(self._sessions),
            "targeted_ips":         len(self._deployments),
            "deployments":          dict(self._deployments),
        }

    def _on_session_complete(self, session: HoneypotSession) -> None:
        """Called when an attacker disconnects from a honeypot."""
        self._sessions.append(session)
        logger.warning(
            f"HONEYPOT CAPTURE: {session.attacker_ip} spent "
            f"{(session.ended_at - session.started_at).total_seconds():.1f}s "
            f"in {session.protocol.value} honeypot. "
            f"Commands: {len(session.commands)} | "
            f"Bytes: {session.bytes_received}"
        )
        if self.on_capture:
            self.on_capture(session)