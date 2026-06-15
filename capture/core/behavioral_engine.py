"""
PIDDS - Behavioral Engine
The brain of Phase 3.
Consumes sessions, updates IP profiles, detects cross-protocol
attack chains, and triggers alerts when kill chain advances.
"""

import logging
from datetime import datetime, timezone
from typing import Callable, Optional

from capture.core.session import NetworkSession, RiskLevel
from capture.core.ip_profile import IPProfile
from capture.core.profile_store import RedisProfileStore
from capture.core.kafka_producer import PIDDSProducer, Topics

logger = logging.getLogger(__name__)


class BehavioralEngine:
    """
    Central processing unit for behavioral analysis.
    Every session from every protocol flows through here.

    Flow:
        session → load profile → ingest → detect changes
              → save profile → emit alerts if needed
    """

    def __init__(
        self,
        store:      RedisProfileStore,
        producer:   Optional[PIDDSProducer]     = None,
        on_alert:   Optional[Callable]          = None,
    ):
        self.store      = store
        self.producer   = producer
        self.on_alert   = on_alert  # callback for real-time dashboard alerts
        self._processed = 0
        self._alerts    = 0

    def process(self, session: NetworkSession) -> IPProfile:
        """
        Main entry point. Feed any NetworkSession in, get back
        the updated IPProfile for that IP.
        """
        # Load or create profile
        profile = self.store.get_or_create(session.source_ip)

        # Capture state before ingestion for change detection
        prev_stage  = profile.kill_chain_stage
        prev_risk   = profile.risk_level
        prev_score  = profile.anomaly_score

        # Ingest session into profile
        profile.ingest(session)
        self._processed += 1

        # Persist updated profile
        self.store.save(profile)

        # Detect meaningful changes and emit alerts
        self._check_for_alerts(profile, prev_stage, prev_risk, prev_score, session)

        return profile

    def get_profile(self, ip_address: str) -> Optional[IPProfile]:
        return self.store.get(ip_address)

    def get_top_threats(self, limit: int = 10) -> list[tuple[str, float]]:
        return self.store.get_high_risk_ips(limit=limit)

    def get_flagged_ips(self) -> list[str]:
        return self.store.get_flagged_ips()

    @property
    def stats(self) -> dict:
        return {
            "sessions_processed":   self._processed,
            "alerts_fired":         self._alerts,
            "flagged_ips":          len(self.store.get_flagged_ips()),
        }

    def _check_for_alerts(
        self,
        profile:    IPProfile,
        prev_stage: int,
        prev_risk:  RiskLevel,
        prev_score: float,
        session:    NetworkSession,
    ) -> None:

        alerts = []

        # Kill chain stage advanced — most important alert
        if profile.kill_chain_stage > prev_stage:
            alerts.append({
                "type":             "kill_chain_advance",
                "ip":               profile.ip_address,
                "from_stage":       prev_stage,
                "to_stage":         profile.kill_chain_stage,
                "stage_name":       profile.to_dict()["kill_chain_name"],
                "predicted_next":   profile.predicted_next,
                "anomaly_score":    profile.anomaly_score,
                "protocol":         session.protocol.value,
                "severity":         "CRITICAL",
            })

        # Risk level escalated
        elif self._risk_escalated(prev_risk, profile.risk_level):
            alerts.append({
                "type":         "risk_escalation",
                "ip":           profile.ip_address,
                "from_risk":    prev_risk.value,
                "to_risk":      profile.risk_level.value,
                "anomaly_score": profile.anomaly_score,
                "protocol":     session.protocol.value,
                "severity":     "HIGH",
            })

        # Anomaly score crossed threshold
        elif prev_score < 0.7 <= profile.anomaly_score:
            alerts.append({
                "type":         "anomaly_threshold",
                "ip":           profile.ip_address,
                "score":        profile.anomaly_score,
                "protocols":    list(profile.total_protocols),
                "severity":     "MEDIUM",
            })

        for alert in alerts:
            self._emit_alert(alert, profile)

    def _emit_alert(self, alert: dict, profile: IPProfile) -> None:
        self._alerts += 1
        logger.warning(f"ALERT [{alert['type']}] {alert['ip']} — {alert}")

        # Push to Kafka behavioral topic
        if self.producer:
            try:
                self.producer._send(
                    Topics.BEHAVIORAL,
                    profile.ip_address,
                    {**alert, "profile": profile.to_dict()}
                )
                self.producer.flush()
            except Exception as e:
                logger.error(f"Failed to emit alert to Kafka: {e}")

        # Call dashboard callback if registered
        if self.on_alert:
            try:
                self.on_alert(alert, profile)
            except Exception as e:
                logger.error(f"Alert callback failed: {e}")

    def _risk_escalated(self, prev: RiskLevel, current: RiskLevel) -> bool:
        order = {
            RiskLevel.UNKNOWN:  0,
            RiskLevel.LOW:      1,
            RiskLevel.MEDIUM:   2,
            RiskLevel.HIGH:     3,
            RiskLevel.CRITICAL: 4,
        }
        return order.get(current, 0) > order.get(prev, 0)