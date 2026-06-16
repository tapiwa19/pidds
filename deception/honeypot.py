"""
PIDDS - Dynamic Honeypot Engine
"""

import socket
import threading
import logging
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Optional
from capture.core.session import Protocol

logger = logging.getLogger(__name__)

BANNERS = {
    Protocol.SSH:    b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
    Protocol.FTP:    b"220 ProFTPD 1.3.6 Server (ProFTPD) [10.0.0.1]\r\n",
    Protocol.TELNET: b"\xff\xfd\x18Ubuntu 22.04.3 LTS\r\nlogin: ",
    Protocol.SMTP:   b"220 mail.internal.corp ESMTP Postfix (Ubuntu)\r\n",
    Protocol.HTTP:   b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\nContent-Length: 0\r\n\r\n",
}

DEFAULT_PORTS = {
    Protocol.SSH:    2222,
    Protocol.FTP:    2121,
    Protocol.TELNET: 2323,
    Protocol.SMTP:   2525,
    Protocol.HTTP:   8888,
}


@dataclass
class HoneypotSession:
    session_id:         str
    attacker_ip:        str
    attacker_port:      int
    protocol:           Protocol
    honeypot_port:      int
    started_at:         datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    ended_at:           Optional[datetime] = None
    bytes_received:     int = 0
    commands:           list = field(default_factory=list)
    credentials_tried:  list = field(default_factory=list)
    is_active:          bool = True

    def record_data(self, data: bytes) -> None:
        self.bytes_received += len(data)
        decoded = data.decode("utf-8", errors="replace").strip()
        if decoded:
            self.commands.append({
                "time": datetime.now(timezone.utc).isoformat(),
                "data": decoded[:500],
            })

    def close(self) -> None:
        self.ended_at = datetime.now(timezone.utc)
        self.is_active = False

    def to_dict(self) -> dict:
        duration = 0
        if self.ended_at:
            duration = int((self.ended_at - self.started_at).total_seconds())
        return {
            "session_id":           self.session_id,
            "attacker_ip":          self.attacker_ip,
            "protocol":             self.protocol.value,
            "honeypot_port":        self.honeypot_port,
            "started_at":           self.started_at.isoformat(),
            "duration_seconds":     duration,
            "bytes_received":       self.bytes_received,
            "commands":             self.commands,
            "credentials_tried":    self.credentials_tried,
            "is_active":            self.is_active,
        }


class HoneypotService:

    def __init__(self, protocol: Protocol, port: int, on_session):
        self.protocol   = protocol
        self.port       = port
        self.on_session = on_session
        self._socket    = None
        self._thread    = None
        self._running   = False
        self._sessions  = []

    def start(self) -> bool:
        try:
            self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._socket.bind(("0.0.0.0", self.port))
            self._socket.listen(10)
            self._socket.settimeout(1.0)
            self._running = True
            self._thread = threading.Thread(
                target=self._accept_loop,
                daemon=True,
                name=f"honeypot-{self.protocol.value}-{self.port}"
            )
            self._thread.start()
            logger.info(f"Honeypot {self.protocol.value} on port {self.port}")
            return True
        except OSError as e:
            logger.error(f"Failed to start honeypot on port {self.port}: {e}")
            return False

    def stop(self) -> None:
        self._running = False
        if self._socket:
            try:
                self._socket.close()
            except Exception:
                pass

    def _accept_loop(self) -> None:
        while self._running:
            try:
                conn, addr = self._socket.accept()
                t = threading.Thread(
                    target=self._handle_connection,
                    args=(conn, addr),
                    daemon=True,
                )
                t.start()
            except socket.timeout:
                continue
            except OSError:
                break

    def _handle_connection(self, conn: socket.socket, addr: tuple) -> None:
        attacker_ip, attacker_port = addr[0], addr[1]
        session = HoneypotSession(
            session_id=str(uuid.uuid4()),
            attacker_ip=attacker_ip,
            attacker_port=attacker_port,
            protocol=self.protocol,
            honeypot_port=self.port,
        )
        self._sessions.append(session)
        logger.warning(f"HONEYPOT HIT: {attacker_ip}:{attacker_port} -> {self.protocol.value}:{self.port}")
        try:
            conn.settimeout(30.0)
            banner = BANNERS.get(self.protocol, b"")
            if banner:
                conn.sendall(banner)
            while session.is_active:
                try:
                    data = conn.recv(4096)
                    if not data:
                        break
                    session.record_data(data)
                    response = self._fake_response(data)
                    if response:
                        conn.sendall(response)
                    elapsed = (datetime.now(timezone.utc) - session.started_at).total_seconds()
                    if elapsed > 60:
                        break
                except socket.timeout:
                    break
        except Exception as e:
            logger.debug(f"Honeypot error: {e}")
        finally:
            session.close()
            conn.close()
            if self.on_session:
                self.on_session(session)

    def _fake_response(self, data: bytes) -> Optional[bytes]:
        decoded = data.decode("utf-8", errors="replace").strip().lower()
        if self.protocol == Protocol.FTP:
            if decoded.startswith("user"):
                return b"331 Password required\r\n"
            if decoded.startswith("pass"):
                return b"230 User logged in\r\n"
            if decoded.startswith("list") or decoded.startswith("ls"):
                return b"150 Opening data connection\r\n226 Transfer complete\r\n"
            if decoded.startswith("quit"):
                return b"221 Goodbye\r\n"
            return b"200 OK\r\n"
        if self.protocol == Protocol.SMTP:
            if decoded.startswith("ehlo") or decoded.startswith("helo"):
                return b"250-mail.internal.corp\r\n250 OK\r\n"
            if decoded.startswith("auth"):
                return b"334 VXNlcm5hbWU6\r\n"
            if decoded.startswith("quit"):
                return b"221 Bye\r\n"
            return b"250 OK\r\n"
        if self.protocol == Protocol.HTTP:
            if b"GET" in data or b"POST" in data:
                return (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Server: Apache/2.4.52\r\n"
                    b"Content-Type: text/html\r\n"
                    b"Content-Length: 45\r\n\r\n"
                    b"<html><body>Internal Portal</body></html>\r\n"
                )
        return None

    @property
    def session_count(self) -> int:
        return len(self._sessions)

    @property
    def active_sessions(self) -> list:
        return [s for s in self._sessions if s.is_active]
