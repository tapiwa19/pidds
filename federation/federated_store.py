"""
PIDDS - Federated Intelligence Layer
Allows PIDDS deployments to anonymously share threat intelligence.
No raw traffic ever leaves. Only behavioral signatures are shared.
Privacy preserved via differential privacy noise injection.
"""

import hashlib
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import numpy as np

from capture.core.ip_profile import IPProfile
from ml_engine.features.extractor import FeatureExtractor

logger = logging.getLogger(__name__)

# This node's anonymous identity — never changes, never reveals location
NODE_ID = hashlib.sha256(str(uuid.getnode()).encode()).hexdigest()[:16]

# Differential privacy noise scale — higher = more privacy, less accuracy
DP_EPSILON = 0.5


@dataclass
class ThreatSignature:
    """
    Anonymous behavioral signature of a threat.
    Contains NO raw IPs, NO hostnames, NO identifying information.
    Only the behavioral pattern that made it dangerous.
    """
    signature_id:       str     = field(default_factory=lambda: str(uuid.uuid4()))
    node_id:            str     = NODE_ID          # anonymous node identifier
    created_at:         str     = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    # Behavioral fingerprint — noisy feature vector for privacy
    feature_vector:     list    = field(default_factory=list)

    # Threat metadata — no identifying info
    kill_chain_stage:   int     = 0
    protocols_used:     list    = field(default_factory=list)
    attack_type:        str     = "unknown"
    anomaly_score:      float   = 0.0
    confidence:         float   = 0.0

    # Aggregated stats only — never individual events
    total_events:       int     = 0
    duration_hours:     float   = 0.0

    def to_dict(self) -> dict:
        return {
            "signature_id":     self.signature_id,
            "node_id":          self.node_id,
            "created_at":       self.created_at,
            "feature_vector":   self.feature_vector,
            "kill_chain_stage": self.kill_chain_stage,
            "protocols_used":   self.protocols_used,
            "attack_type":      self.attack_type,
            "anomaly_score":    self.anomaly_score,
            "confidence":       self.confidence,
            "total_events":     self.total_events,
            "duration_hours":   self.duration_hours,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ThreatSignature":
        s = cls()
        for k, v in d.items():
            if hasattr(s, k):
                setattr(s, k, v)
        return s


class FederatedStore:
    """
    Manages local collection and sharing of threat signatures.

    Privacy guarantees:
    1. No raw IPs or hostnames ever leave this node
    2. Feature vectors have Laplace noise injected (differential privacy)
    3. Only confirmed threats (kill chain stage >= 2) are shared
    4. Minimum event threshold before sharing (prevents single-event leaks)
    5. Node ID is a one-way hash of hardware ID — unlinkable to location
    """

    def __init__(self):
        self.extractor          = FeatureExtractor()
        self._local_signatures: list[ThreatSignature]   = []
        self._received:         list[ThreatSignature]   = []
        self._shared_ids:       set[str]                = set()

    def extract_signature(self, profile: IPProfile) -> Optional[ThreatSignature]:
        """
        Extract an anonymous threat signature from a profile.
        Returns None if profile doesn't meet sharing threshold.
        """
        # Only share confirmed threats
        if profile.kill_chain_stage < 2:
            return None

        # Need minimum events for meaningful signature
        if profile.total_events < 10:
            return None

        # Extract feature vector
        features = self.extractor.extract(profile)

        # Inject Laplace noise for differential privacy
        noisy_features = self._add_dp_noise(features)

        # Determine attack type from behavior
        attack_type = self._classify_attack_type(profile)

        # Calculate duration
        first   = profile.first_seen
        last    = profile.last_seen
        hours   = (last - first).total_seconds() / 3600

        sig = ThreatSignature(
            feature_vector      = noisy_features.tolist(),
            kill_chain_stage    = profile.kill_chain_stage,
            protocols_used      = list(profile.total_protocols),
            attack_type         = attack_type,
            anomaly_score       = round(profile.anomaly_score, 3),
            confidence          = self._calculate_confidence(profile),
            total_events        = profile.total_events,
            duration_hours      = round(hours, 2),
        )

        self._local_signatures.append(sig)
        logger.info(f"Extracted signature {sig.signature_id[:8]} — {attack_type} stage={profile.kill_chain_stage}")
        return sig

    def receive_signature(self, sig_dict: dict) -> bool:
        """
        Receive a signature from another node.
        Validates before accepting.
        """
        try:
            sig = ThreatSignature.from_dict(sig_dict)

            # Reject our own signatures coming back
            if sig.node_id == NODE_ID:
                return False

            # Reject duplicates
            if sig.signature_id in self._shared_ids:
                return False

            # Basic validation
            if not sig.feature_vector or len(sig.feature_vector) == 0:
                return False

            if sig.kill_chain_stage < 1 or sig.anomaly_score <= 0:
                return False

            self._received.append(sig)
            self._shared_ids.add(sig.signature_id)
            logger.info(
                f"Received signature from node {sig.node_id} — "
                f"{sig.attack_type} stage={sig.kill_chain_stage}"
            )
            return True

        except Exception as e:
            logger.error(f"Failed to receive signature: {e}")
            return False

    def get_global_threat_patterns(self) -> dict:
        """
        Aggregate all received signatures into global threat intelligence.
        Returns patterns useful for improving local detection.
        """
        all_sigs = self._received

        if not all_sigs:
            return {"patterns": [], "total_signatures": 0}

        # Group by attack type
        by_type: dict[str, list] = {}
        for sig in all_sigs:
            t = sig.attack_type
            if t not in by_type:
                by_type[t] = []
            by_type[t].append(sig)

        patterns = []
        for attack_type, sigs in by_type.items():
            # Average feature vectors across signatures of same type
            vectors = np.array([s.feature_vector for s in sigs
                               if len(s.feature_vector) > 0])

            if len(vectors) == 0:
                continue

            avg_vector  = vectors.mean(axis=0).tolist()
            avg_stage   = np.mean([s.kill_chain_stage for s in sigs])
            avg_score   = np.mean([s.anomaly_score for s in sigs])
            protocols   = list(set(
                p for s in sigs for p in s.protocols_used
            ))

            patterns.append({
                "attack_type":          attack_type,
                "signature_count":      len(sigs),
                "avg_kill_chain_stage": round(float(avg_stage), 1),
                "avg_anomaly_score":    round(float(avg_score), 3),
                "common_protocols":     protocols,
                "avg_feature_vector":   [round(x, 3) for x in avg_vector[:8]],
            })

        patterns.sort(key=lambda x: x["signature_count"], reverse=True)

        return {
            "patterns":             patterns,
            "total_signatures":     len(all_sigs),
            "contributing_nodes":   len(set(s.node_id for s in all_sigs)),
            "generated_at":         datetime.now(timezone.utc).isoformat(),
        }

    def get_pending_outbound(self) -> list[dict]:
        """Return signatures ready to share with other nodes."""
        pending = [
            s for s in self._local_signatures
            if s.signature_id not in self._shared_ids
        ]
        for s in pending:
            self._shared_ids.add(s.signature_id)
        return [s.to_dict() for s in pending]

    def stats(self) -> dict:
        return {
            "node_id":              NODE_ID,
            "local_signatures":     len(self._local_signatures),
            "received_signatures":  len(self._received),
            "contributing_nodes":   len(set(s.node_id for s in self._received)),
            "dp_epsilon":           DP_EPSILON,
        }

    def _add_dp_noise(self, features: np.ndarray) -> np.ndarray:
        """
        Laplace mechanism for differential privacy.
        Adds calibrated noise so individual events can't be reconstructed.
        """
        sensitivity = 1.0
        scale       = sensitivity / DP_EPSILON
        noise       = np.random.laplace(0, scale, features.shape)
        noisy       = features + noise
        return np.clip(noisy, 0, None).astype(np.float32)

    def _classify_attack_type(self, profile: IPProfile) -> str:
        """Infer attack type from behavioral profile."""
        if profile.exfil_attempts > 0:
            return "data_exfiltration"
        if profile.commands_executed > 0:
            return "command_execution"
        if len(profile.unique_ports) > 20:
            return "port_scanning"
        if len(profile.unique_usernames) > 5:
            return "credential_stuffing"
        if profile.failed_auths > 10:
            return "brute_force"
        if len(profile.total_protocols) >= 3:
            return "apt_multi_protocol"
        return "reconnaissance"

    def _calculate_confidence(self, profile: IPProfile) -> float:
        """Confidence in the threat signature quality."""
        score = 0.0
        if profile.total_events >= 50:    score += 0.3
        elif profile.total_events >= 20:  score += 0.2
        elif profile.total_events >= 10:  score += 0.1
        if profile.kill_chain_stage >= 3: score += 0.3
        elif profile.kill_chain_stage >= 2: score += 0.2
        if len(profile.total_protocols) >= 3: score += 0.2
        score += profile.anomaly_score * 0.2
        return round(min(score, 1.0), 3)