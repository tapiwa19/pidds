"""
PIDDS - Feature Extractor
Converts IPProfile behavioral data into ML feature vectors.
This is the bridge between raw behavioral data and the ML models.
Every feature has a reason — nothing arbitrary.
"""

import numpy as np
from capture.core.ip_profile import IPProfile
from capture.core.session import Protocol


# Feature names in exact order they appear in the vector.
# Order never changes — models depend on this being stable.
FEATURE_NAMES = [
    # Volume features
    "total_events",
    "total_bytes_sent",
    "total_bytes_received",
    "bytes_ratio",                  # sent/received — exfil has high ratio

    # Protocol diversity
    "protocol_count",               # how many protocols used
    "has_ssh",
    "has_ftp",
    "has_telnet",
    "has_http",
    "has_smtp",
    "has_snmp",

    # Authentication behavior
    "failed_auths",
    "successful_auths",
    "auth_failure_ratio",           # failures / total auth attempts
    "unique_username_count",        # many usernames = credential stuffing

    # Port behavior
    "unique_port_count",            # high = scanning

    # Dangerous actions
    "commands_executed",
    "exfil_attempts",

    # Kill chain
    "kill_chain_stage",

    # Timing — off-hours activity is suspicious
    "night_activity_ratio",         # events between 00:00-06:00 / total
    "peak_hour_concentration",      # how concentrated activity is in one hour

    # Per-protocol failure ratios
    "ssh_failure_ratio",
    "ftp_failure_ratio",
    "http_failure_ratio",
    "smtp_failure_ratio",
    "snmp_failure_ratio",
]

FEATURE_DIM = len(FEATURE_NAMES)


class FeatureExtractor:
    """
    Extracts a fixed-length numerical feature vector from an IPProfile.
    Output is always shape (FEATURE_DIM,) — stable for ML models.
    """

    def extract(self, profile: IPProfile) -> np.ndarray:
        """
        Main extraction method.
        Returns numpy array of shape (FEATURE_DIM,).
        All values normalized to reasonable ranges.
        """
        features = np.zeros(FEATURE_DIM, dtype=np.float32)
        i = 0

        # Volume features
        features[i] = self._clip(profile.total_events, 0, 1000)
        i += 1
        features[i] = self._log_scale(profile.total_bytes_sent)
        i += 1
        features[i] = self._log_scale(profile.total_bytes_received)
        i += 1
        features[i] = self._bytes_ratio(
            profile.total_bytes_sent, profile.total_bytes_received
        )
        i += 1

        # Protocol diversity
        protocols = profile.total_protocols
        features[i] = len(protocols)
        i += 1
        features[i] = float("ssh"    in protocols)
        i += 1
        features[i] = float("ftp"    in protocols)
        i += 1
        features[i] = float("telnet" in protocols)
        i += 1
        features[i] = float("http"   in protocols or "https" in protocols)
        i += 1
        features[i] = float("smtp"   in protocols)
        i += 1
        features[i] = float("snmp"   in protocols)
        i += 1

        # Authentication behavior
        features[i] = self._clip(profile.failed_auths, 0, 500)
        i += 1
        features[i] = self._clip(profile.successful_auths, 0, 100)
        i += 1
        total_auth = profile.failed_auths + profile.successful_auths
        features[i] = profile.failed_auths / total_auth if total_auth > 0 else 0.0
        i += 1
        features[i] = self._clip(len(profile.unique_usernames), 0, 100)
        i += 1

        # Port behavior
        features[i] = self._clip(len(profile.unique_ports), 0, 1000)
        i += 1

        # Dangerous actions
        features[i] = self._clip(profile.commands_executed, 0, 50)
        i += 1
        features[i] = self._clip(profile.exfil_attempts, 0, 20)
        i += 1

        # Kill chain
        features[i] = float(profile.kill_chain_stage)
        i += 1

        # Timing features
        total_events = max(profile.total_events, 1)
        night_events = sum(profile.active_hours[0:6])
        features[i] = night_events / total_events
        i += 1
        peak_hour = max(profile.active_hours)
        features[i] = peak_hour / total_events
        i += 1

        # Per-protocol failure ratios
        for proto in ["ssh", "ftp", "http", "smtp", "snmp"]:
            stats = profile.protocol_stats.get(proto)
            if stats and stats.event_count > 0:
                features[i] = stats.failure_count / stats.event_count
            else:
                features[i] = 0.0
            i += 1

        assert i == FEATURE_DIM, f"Feature count mismatch: {i} vs {FEATURE_DIM}"
        return features

    def extract_batch(self, profiles: list[IPProfile]) -> np.ndarray:
        """Extract features for multiple profiles. Returns (N, FEATURE_DIM)."""
        return np.array([self.extract(p) for p in profiles], dtype=np.float32)

    def _clip(self, value: float, min_val: float, max_val: float) -> float:
        return float(max(min_val, min(value, max_val)))

    def _log_scale(self, value: float) -> float:
        """Log scale for byte counts — prevents large values dominating."""
        if value <= 0:
            return 0.0
        return float(np.log1p(value))

    def _bytes_ratio(self, sent: int, received: int) -> float:
        """Ratio of bytes sent to received. High = potential exfiltration."""
        if received == 0 and sent == 0:
            return 0.0
        if received == 0:
            return 1.0
        return float(min(sent / received, 10.0))