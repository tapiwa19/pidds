"""
PIDDS - Base Parser Interface
Every protocol parser inherits from this.
Enforces the contract: one input, one NetworkSession output.
"""

from abc import ABC, abstractmethod
from typing import Optional
from .session import NetworkSession


class BaseParser(ABC):
    """
    All protocol parsers inherit from this.
    Implement parse() and that's it — the rest is handled upstream.
    """

    def __init__(self, dest_ip: str, dest_port: int):
        self.dest_ip    = dest_ip
        self.dest_port  = dest_port
        self._sessions: list[NetworkSession] = []

    @abstractmethod
    def parse(self, raw_data: bytes, source_ip: str, source_port: int) -> Optional[NetworkSession]:
        """
        Takes raw bytes off the wire.
        Returns a fully populated NetworkSession or None if not enough data yet.
        Every parser must implement this.
        """
        ...

    @property
    def protocol_name(self) -> str:
        return self.__class__.__name__.replace("Parser", "").lower()

    def get_pending_sessions(self) -> list[NetworkSession]:
        """Drain any sessions buffered inside the parser."""
        sessions = self._sessions.copy()
        self._sessions.clear()
        return sessions