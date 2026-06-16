"""
PIDDS - Deception Trigger
The bridge between prediction and deception.
When the behavioral engine detects kill chain progression,
this fires and deploys the right honeypots automatically.
"""

import logging
from capture.core.ip_profile import IPProfile
from capture.core.session import RiskLevel
from ml_engine.models.sequence_predictor import SequencePredictor
from deception.orchestrator import HoneypotOrchestrator

logger = logging.getLogger(__name__)

# Minimum kill chain stage before we deploy deception
DECEPTION_TRIGGER_STAGE = 1

# Minimum anomaly score before we deploy deception
DECEPTION_TRIGGER_SCORE = 0.5


class DeceptionTrigger:
    """
    Evaluates IPProfiles and fires honeypot deployment
    when threat thresholds are crossed.

    Called by the behavioral engine on every profile update.
    """

    def __init__(
        self,
        orchestrator:   HoneypotOrchestrator,
        predictor:      SequencePredictor,
    ):
        self.orchestrator   = orchestrator
        self.predictor      = predictor
        self._triggered:    set[str] = set()  # IPs already triggered
        self._deployments:  list[dict] = []

    def evaluate(self, profile: IPProfile) -> Optional[dict]:
        """
        Evaluate a profile. Deploy honeypots if thresholds crossed.
        Returns deployment info if triggered, None otherwise.
        """
        ip = profile.ip_address

        # Skip if already triggered for this IP
        if ip in self._triggered:
            return None

        # Check thresholds
        if (profile.kill_chain_stage < DECEPTION_TRIGGER_STAGE
                and profile.anomaly_score < DECEPTION_TRIGGER_SCORE):
            return None

        # Get prediction for next stage
        prediction = self.predictor.predict(ip, profile.kill_chain_stage)

        # Only deploy if we predict advancement
        if prediction.next_stage <= profile.kill_chain_stage:
            return None

        # Deploy honeypots for predicted next protocols
        deployed = self.orchestrator.deploy_for_prediction(
            target_ip       = ip,
            next_protocols  = prediction.likely_protocols,
        )

        if not deployed:
            return None

        self._triggered.add(ip)

        deployment = {
            "ip":               ip,
            "triggered_at":     __import__("datetime").datetime.utcnow().isoformat(),
            "kill_chain_stage": profile.kill_chain_stage,
            "predicted_next":   prediction.next_stage_name,
            "confidence":       prediction.confidence,
            "deployed":         deployed,
            "threat_summary":   prediction.threat_summary,
        }

        self._deployments.append(deployment)

        logger.warning(
            f"DECEPTION TRIGGERED for {ip}: "
            f"stage={profile.kill_chain_stage} "
            f"predicted={prediction.next_stage_name} "
            f"deployed={deployed}"
        )

        return deployment

    def get_deployments(self) -> list[dict]:
        return self._deployments

    def reset(self, ip: str) -> None:
        """Allow re-triggering for an IP (e.g. after incident resolved)."""
        self._triggered.discard(ip)

    @property
    def stats(self) -> dict:
        return {
            "triggered_ips":    len(self._triggered),
            "total_deployments": len(self._deployments),
        }


# Fix missing import
from typing import Optional