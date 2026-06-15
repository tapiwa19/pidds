"""
PIDDS - IP Behavioral Profile
Tracks the full behavioral identity of an IP across all protocols.
This is the core innovation — cross-protocol behavioral fingerprinting.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from capture.core.session import NetworkSession, Protocol, EventType, RiskLevel


# Kill chain stages mapped to MITRE ATT&CK
KILL_CHAIN_STAGES = {
    0: "none",
    1: "reconnaissance",
    2: "exploitation",
    3: "lateral_movement",
    4: "exfiltration",
    5: "impact",
}

# Cross-protocol sequences that indicate kill chain progression
# If an IP does these in order, it's moving through an attack chain
ATTACK_SEQUENCES = [
    # Classic network recon → exploitation
    ([EventType.PORT_SCAN, EventType.SERVICE_PROBE, EventType.AUTH_ATTEMPT], 2),
    # Brute force → credential stuffing → data theft
    ([EventType.BRUTE_FORCE, EventType.CREDENTIAL_STUFFING, EventType.DATA_TRANSFER], 3),
    # Recon → exploitation → exfil
    ([EventType.SERVICE_PROBE, EventType.COMMAND_EXECUTED, EventType.EXFILTRATION], 4),
    # Web scanning → SQLi → exfil
    ([EventType.PORT_SCAN, EventType.COMMAND_EXECUTED, EventType.EXFILTRATION], 4),
]


@dataclass
class ProtocolStats:
    """Per-protocol statistics within a behavioral profile."""
    event_count:    int     = 0
    failure_count:  int     = 0
    success_count:  int     = 0
    bytes_sent:     int     = 0
    bytes_received: int     = 0
    last_seen:      Optional[datetime] = None

    @property
    def failure_ratio(self) -> float:
        if self.event_count == 0:
            return 0.0
        return self.failure_count / self.event_count


@dataclass
class IPProfile:
    """
    Complete behavioral identity of an IP address.
    Built incrementally from NetworkSession objects.
    Lives in Redis during active monitoring.
    Persisted to TimescaleDB for historical analysis.
    """

    ip_address:         str
    first_seen:         datetime        = field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen:          datetime        = field(default_factory=lambda: datetime.now(timezone.utc))

    # Aggregate counters
    total_events:       int             = 0
    total_protocols:    set             = field(default_factory=set)
    total_bytes_sent:   int             = 0
    total_bytes_received: int           = 0

    # Per-protocol breakdown
    protocol_stats:     dict            = field(default_factory=dict)

    # Event history — last 50 events for sequence analysis
    event_history:      list            = field(default_factory=list)
    MAX_HISTORY:        int             = 50

    # Behavioral signals
    unique_ports:       set             = field(default_factory=set)
    unique_usernames:   set             = field(default_factory=set)
    failed_auths:       int             = 0
    successful_auths:   int             = 0
    commands_executed:  int             = 0
    exfil_attempts:     int             = 0

    # Risk state
    anomaly_score:      float           = 0.0
    risk_level:         RiskLevel       = RiskLevel.UNKNOWN
    kill_chain_stage:   int             = 0
    predicted_next:     Optional[str]   = None
    is_flagged:         bool            = False

    # Timing patterns
    active_hours:       list            = field(default_factory=lambda: [0] * 24)

    def ingest(self, session: NetworkSession) -> None:
        """
        Feed a new session into this profile.
        Updates all counters, detects sequences, recalculates risk.
        """
        now = datetime.now(timezone.utc)
        self.last_seen          = now
        self.total_events       += 1
        self.total_bytes_sent   += session.bytes_sent
        self.total_bytes_received += session.bytes_received

        # Track protocol diversity
        self.total_protocols.add(session.protocol.value)

        # Update per-protocol stats
        proto = session.protocol.value
        if proto not in self.protocol_stats:
            self.protocol_stats[proto] = ProtocolStats()

        ps = self.protocol_stats[proto]
        ps.event_count      += 1
        ps.bytes_sent       += session.bytes_sent
        ps.bytes_received   += session.bytes_received
        ps.last_seen        = now

        if session.success:
            ps.success_count += 1
            self.successful_auths += 1
        else:
            ps.failure_count += 1
            self.failed_auths += 1

        # Track port diversity
        if session.dest_port:
            self.unique_ports.add(session.dest_port)

        # Track username diversity — many usernames = credential stuffing
        if session.username:
            self.unique_usernames.add(session.username)

        # Track dangerous events
        if session.event_type == EventType.COMMAND_EXECUTED:
            self.commands_executed += 1
        if session.event_type == EventType.EXFILTRATION:
            self.exfil_attempts += 1

        # Track activity hour
        self.active_hours[now.hour] += 1

        # Append to event history
        self.event_history.append({
            "time":         now.isoformat(),
            "protocol":     session.protocol.value,
            "event_type":   session.event_type.value,
            "success":      session.success,
            "dest_port":    session.dest_port,
        })

        # Keep history bounded
        if len(self.event_history) > self.MAX_HISTORY:
            self.event_history = self.event_history[-self.MAX_HISTORY:]

        # Recalculate everything
        self._detect_kill_chain()
        self._calculate_anomaly_score()
        self._update_risk_level()
        self._predict_next_action()

    def _detect_kill_chain(self) -> None:
        """
        Scan event history for known attack sequences.
        Advances kill chain stage when sequence is detected.
        """
        if len(self.event_history) < 2:
            return

        recent_events = [
            EventType(e["event_type"])
            for e in self.event_history[-20:]
        ]

        for sequence, stage in ATTACK_SEQUENCES:
            if self._sequence_present(recent_events, sequence):
                if stage > self.kill_chain_stage:
                    self.kill_chain_stage = stage
                    self.is_flagged = True
                break

        # Direct escalation for severe single events
        if self.exfil_attempts > 0:
            self.kill_chain_stage = max(self.kill_chain_stage, 4)
        elif self.commands_executed > 0:
            self.kill_chain_stage = max(self.kill_chain_stage, 2)

    def _sequence_present(
        self,
        history: list,
        sequence: list
    ) -> bool:
        """Check if a sequence of event types appears in order in history."""
        seq_idx = 0
        for event in history:
            if event == sequence[seq_idx]:
                seq_idx += 1
                if seq_idx == len(sequence):
                    return True
        return False

    def _calculate_anomaly_score(self) -> None:
        """
        Composite anomaly score 0.0 - 1.0.
        Higher = more anomalous = more dangerous.
        This feeds directly into the ML engine in Phase 4.
        """
        score = 0.0

        # Port diversity — scanning behavior
        port_diversity = len(self.unique_ports)
        if port_diversity > 20:
            score += 0.25
        elif port_diversity > 10:
            score += 0.15
        elif port_diversity > 5:
            score += 0.05

        # Protocol diversity — cross-protocol attack
        proto_count = len(self.total_protocols)
        if proto_count >= 4:
            score += 0.20
        elif proto_count >= 2:
            score += 0.10

        # Failure ratio
        total_auth = self.failed_auths + self.successful_auths
        if total_auth > 0:
            fail_ratio = self.failed_auths / total_auth
            score += fail_ratio * 0.25

        # Username diversity — credential stuffing
        username_count = len(self.unique_usernames)
        if username_count > 10:
            score += 0.15
        elif username_count > 5:
            score += 0.08

        # Dangerous actions
        if self.commands_executed > 0:
            score += min(self.commands_executed * 0.05, 0.15)
        if self.exfil_attempts > 0:
            score += 0.20

        # Kill chain stage
        score += self.kill_chain_stage * 0.05

        self.anomaly_score = min(round(score, 3), 1.0)

    def _update_risk_level(self) -> None:
        score = self.anomaly_score
        stage = self.kill_chain_stage

        if stage >= 4 or score >= 0.85:
            self.risk_level = RiskLevel.CRITICAL
        elif stage >= 2 or score >= 0.65:
            self.risk_level = RiskLevel.HIGH
        elif stage >= 1 or score >= 0.40:
            self.risk_level = RiskLevel.MEDIUM
        elif score >= 0.15:
            self.risk_level = RiskLevel.LOW
        else:
            self.risk_level = RiskLevel.UNKNOWN

    def _predict_next_action(self) -> None:
        """
        Rule-based next action prediction.
        Phase 5 replaces this with the LSTM model.
        For now this gives us immediate value while ML trains.
        """
        stage = self.kill_chain_stage

        if stage == 0:
            if len(self.unique_ports) > 5:
                self.predicted_next = "service_enumeration"
            else:
                self.predicted_next = None

        elif stage == 1:
            # Recon complete — likely moving to exploitation
            self.predicted_next = "authentication_attack"

        elif stage == 2:
            # Exploitation underway
            if self.successful_auths > 0:
                self.predicted_next = "lateral_movement"
            else:
                self.predicted_next = "persistence_attempt"

        elif stage == 3:
            # Lateral movement
            self.predicted_next = "data_exfiltration"

        elif stage >= 4:
            self.predicted_next = "impact_or_cleanup"

    def to_dict(self) -> dict:
        return {
            "ip_address":           self.ip_address,
            "first_seen":           self.first_seen.isoformat(),
            "last_seen":            self.last_seen.isoformat(),
            "total_events":         self.total_events,
            "total_protocols":      list(self.total_protocols),
            "total_bytes_sent":     self.total_bytes_sent,
            "total_bytes_received": self.total_bytes_received,
            "unique_ports":         list(self.unique_ports),
            "unique_usernames":     len(self.unique_usernames),
            "failed_auths":         self.failed_auths,
            "successful_auths":     self.successful_auths,
            "commands_executed":    self.commands_executed,
            "exfil_attempts":       self.exfil_attempts,
            "anomaly_score":        self.anomaly_score,
            "risk_level":           self.risk_level.value,
            "kill_chain_stage":     self.kill_chain_stage,
            "kill_chain_name":      KILL_CHAIN_STAGES.get(self.kill_chain_stage, "unknown"),
            "predicted_next":       self.predicted_next,
            "is_flagged":           self.is_flagged,
            "protocol_stats":       {
                k: {
                    "event_count":   v.event_count,
                    "failure_count": v.failure_count,
                    "success_count": v.success_count,
                    "failure_ratio": round(v.failure_ratio, 3),
                }
                for k, v in self.protocol_stats.items()
            },
            "event_history":        self.event_history[-10:],
        }

    def __repr__(self):
        return (
            f"<IPProfile {self.ip_address} "
            f"events={self.total_events} "
            f"protocols={self.total_protocols} "
            f"stage={self.kill_chain_stage} "
            f"score={self.anomaly_score:.3f} "
            f"risk={self.risk_level.value}>"
        )