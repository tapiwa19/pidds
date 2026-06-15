"""
PIDDS - Kafka Producer
Ships NetworkSession objects into Kafka topics asynchronously.
Every component that needs to publish events uses this.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Optional

from kafka import KafkaProducer
from kafka.errors import KafkaError

from capture.core.session import NetworkSession, RiskLevel

logger = logging.getLogger(__name__)


# Kafka topic definitions — one source of truth
class Topics:
    RAW_EVENTS      = "pidds.raw.events"       # all sessions, unfiltered
    SUSPICIOUS      = "pidds.suspicious"        # flagged sessions only
    INCIDENTS       = "pidds.incidents"         # confirmed attack incidents
    BEHAVIORAL      = "pidds.behavioral"        # behavioral profile updates
    DECEPTION       = "pidds.deception"         # honeypot trigger events


class PIDDSProducer:
    """
    Wraps KafkaProducer with PIDDS-specific routing logic.
    Automatically routes sessions to the right topic based on risk.
    """

    def __init__(self, bootstrap_servers: str = "localhost:9092"):
        self.bootstrap_servers = bootstrap_servers
        self._producer: Optional[KafkaProducer] = None
        self._connected = False

    def connect(self) -> bool:
        try:
            self._producer = KafkaProducer(
                bootstrap_servers   = self.bootstrap_servers,
                value_serializer    = lambda v: json.dumps(v).encode("utf-8"),
                key_serializer      = lambda k: k.encode("utf-8") if k else None,
                acks                = "all",        # wait for all replicas
                retries             = 3,
                retry_backoff_ms    = 300,
                compression_type    = "gzip",
                batch_size          = 16384,
                linger_ms           = 10,           # batch for 10ms before sending
            )
            self._connected = True
            logger.info(f"Kafka producer connected to {self.bootstrap_servers}")
            return True
        except KafkaError as e:
            logger.error(f"Kafka connection failed: {e}")
            self._connected = False
            return False

    def publish(self, session: NetworkSession) -> bool:
        if not self._connected or not self._producer:
            logger.warning("Producer not connected — dropping event")
            return False

        payload = session.to_kafka_payload()

        try:
            # Always publish to raw events
            self._send(Topics.RAW_EVENTS, session.source_ip, payload)

            # Route to additional topics based on risk
            if session.is_suspicious():
                self._send(Topics.SUSPICIOUS, session.source_ip, payload)

            if session.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                incident_payload = self._build_incident(session)
                self._send(Topics.INCIDENTS, session.source_ip, incident_payload)

            if session.kill_chain_stage >= 3:
                # Stage 3+ means lateral movement or exfil — trigger deception
                self._send(Topics.DECEPTION, session.source_ip, payload)

            return True

        except KafkaError as e:
            logger.error(f"Failed to publish session {session.session_id}: {e}")
            return False

    def _send(self, topic: str, key: str, payload: dict) -> None:
        self._producer.send(topic, key=key, value=payload)

    def _build_incident(self, session: NetworkSession) -> dict:
        return {
            "detected_at"       : datetime.now(timezone.utc).isoformat(),
            "source_ip"         : session.source_ip,
            "attack_type"       : session.event_type.value,
            "protocol"          : session.protocol.value,
            "risk_level"        : session.risk_level.value,
            "kill_chain_stage"  : session.kill_chain_stage,
            "confidence"        : session.anomaly_score,
            "session_id"        : session.session_id,
            "metadata"          : session.metadata,
        }

    def flush(self) -> None:
        if self._producer:
            self._producer.flush()

    def close(self) -> None:
        if self._producer:
            self._producer.flush()
            self._producer.close()
            self._connected = False
            logger.info("Kafka producer closed")

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.close()