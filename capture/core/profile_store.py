"""
PIDDS - Redis Profile Store
Stores and retrieves IPProfile objects from Redis.
Sub-millisecond lookup during active attack tracking.
Profiles expire after 24 hours of inactivity.
"""

import json
import logging
from typing import Optional
from datetime import datetime, timezone

import redis

from capture.core.ip_profile import IPProfile, ProtocolStats
from capture.core.session import RiskLevel

logger = logging.getLogger(__name__)

PROFILE_TTL_SECONDS = 86400        # 24 hours
FLAGGED_TTL_SECONDS = 604800       # 7 days for flagged IPs
KEY_PREFIX          = "pidds:profile:"
FLAGGED_SET_KEY     = "pidds:flagged_ips"
HIGH_RISK_SET_KEY   = "pidds:high_risk_ips"


class RedisProfileStore:
    """
    Fast profile storage and retrieval using Redis.
    Handles serialization of IPProfile to/from JSON.
    """

    def __init__(self, host: str = "localhost", port: int = 6379, db: int = 0):
        self.host   = host
        self.port   = port
        self.db     = db
        self._client: Optional[redis.Redis] = None

    def connect(self) -> bool:
        try:
            self._client = redis.Redis(
                host            = self.host,
                port            = self.port,
                db              = self.db,
                decode_responses = True,
                socket_timeout  = 2.0,
            )
            self._client.ping()
            logger.info(f"Redis connected at {self.host}:{self.port}")
            return True
        except redis.RedisError as e:
            logger.error(f"Redis connection failed: {e}")
            return False

    def get(self, ip_address: str) -> Optional[IPProfile]:
        """Retrieve profile for an IP. Returns None if not found."""
        if not self._client:
            return None
        try:
            key  = self._make_key(ip_address)
            data = self._client.get(key)
            if not data:
                return None
            return self._deserialize(ip_address, json.loads(data))
        except (redis.RedisError, json.JSONDecodeError) as e:
            logger.error(f"Redis get failed for {ip_address}: {e}")
            return None

    def save(self, profile: IPProfile) -> bool:
        """Save or update a profile. Resets TTL on each save."""
        if not self._client:
            return False
        try:
            key     = self._make_key(profile.ip_address)
            data    = json.dumps(self._serialize(profile))
            ttl     = FLAGGED_TTL_SECONDS if profile.is_flagged else PROFILE_TTL_SECONDS

            pipe = self._client.pipeline()
            pipe.setex(key, ttl, data)

            # Maintain sorted sets for fast risk-level queries
            if profile.is_flagged:
                pipe.sadd(FLAGGED_SET_KEY, profile.ip_address)
            if profile.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                pipe.zadd(HIGH_RISK_SET_KEY, {profile.ip_address: profile.anomaly_score})

            pipe.execute()
            return True
        except redis.RedisError as e:
            logger.error(f"Redis save failed for {profile.ip_address}: {e}")
            return False

    def get_or_create(self, ip_address: str) -> IPProfile:
        """Get existing profile or create a fresh one."""
        profile = self.get(ip_address)
        if profile is None:
            profile = IPProfile(ip_address=ip_address)
        return profile

    def get_flagged_ips(self) -> list[str]:
        """Return all currently flagged IP addresses."""
        if not self._client:
            return []
        try:
            return list(self._client.smembers(FLAGGED_SET_KEY))
        except redis.RedisError:
            return []

    def get_high_risk_ips(self, limit: int = 20) -> list[tuple[str, float]]:
        """Return top N highest anomaly score IPs."""
        if not self._client:
            return []
        try:
            results = self._client.zrevrangebyscore(
                HIGH_RISK_SET_KEY, "+inf", "-inf",
                start=0, num=limit, withscores=True
            )
            return [(ip, score) for ip, score in results]
        except redis.RedisError:
            return []

    def delete(self, ip_address: str) -> bool:
        if not self._client:
            return False
        try:
            key = self._make_key(ip_address)
            self._client.delete(key)
            self._client.srem(FLAGGED_SET_KEY, ip_address)
            self._client.zrem(HIGH_RISK_SET_KEY, ip_address)
            return True
        except redis.RedisError:
            return False

    def flush_all(self) -> None:
        """For testing only — wipes all PIDDS keys."""
        if not self._client:
            return
        keys = self._client.keys(f"{KEY_PREFIX}*")
        if keys:
            self._client.delete(*keys)
        self._client.delete(FLAGGED_SET_KEY, HIGH_RISK_SET_KEY)

    def _make_key(self, ip: str) -> str:
        return f"{KEY_PREFIX}{ip}"

    def _serialize(self, profile: IPProfile) -> dict:
        return {
            "first_seen":           profile.first_seen.isoformat(),
            "last_seen":            profile.last_seen.isoformat(),
            "total_events":         profile.total_events,
            "total_protocols":      list(profile.total_protocols),
            "total_bytes_sent":     profile.total_bytes_sent,
            "total_bytes_received": profile.total_bytes_received,
            "unique_ports":         list(profile.unique_ports),
            "unique_usernames":     list(profile.unique_usernames),
            "failed_auths":         profile.failed_auths,
            "successful_auths":     profile.successful_auths,
            "commands_executed":    profile.commands_executed,
            "exfil_attempts":       profile.exfil_attempts,
            "anomaly_score":        profile.anomaly_score,
            "risk_level":           profile.risk_level.value,
            "kill_chain_stage":     profile.kill_chain_stage,
            "predicted_next":       profile.predicted_next,
            "is_flagged":           profile.is_flagged,
            "active_hours":         profile.active_hours,
            "event_history":        profile.event_history,
            "protocol_stats":       {
                k: {
                    "event_count":   v.event_count,
                    "failure_count": v.failure_count,
                    "success_count": v.success_count,
                    "bytes_sent":    v.bytes_sent,
                    "bytes_received": v.bytes_received,
                }
                for k, v in profile.protocol_stats.items()
            },
        }

    def _deserialize(self, ip_address: str, data: dict) -> IPProfile:
        profile = IPProfile(ip_address=ip_address)
        profile.first_seen          = datetime.fromisoformat(data["first_seen"])
        profile.last_seen           = datetime.fromisoformat(data["last_seen"])
        profile.total_events        = data["total_events"]
        profile.total_protocols     = set(data["total_protocols"])
        profile.total_bytes_sent    = data["total_bytes_sent"]
        profile.total_bytes_received = data["total_bytes_received"]
        profile.unique_ports        = set(data["unique_ports"])
        profile.unique_usernames    = set(data["unique_usernames"])
        profile.failed_auths        = data["failed_auths"]
        profile.successful_auths    = data["successful_auths"]
        profile.commands_executed   = data["commands_executed"]
        profile.exfil_attempts      = data["exfil_attempts"]
        profile.anomaly_score       = data["anomaly_score"]
        profile.risk_level          = RiskLevel(data["risk_level"])
        profile.kill_chain_stage    = data["kill_chain_stage"]
        profile.predicted_next      = data.get("predicted_next")
        profile.is_flagged          = data["is_flagged"]
        profile.active_hours        = data["active_hours"]
        profile.event_history       = data["event_history"]

        for proto, stats in data.get("protocol_stats", {}).items():
            ps = ProtocolStats()
            ps.event_count   = stats["event_count"]
            ps.failure_count = stats["failure_count"]
            ps.success_count = stats["success_count"]
            ps.bytes_sent    = stats["bytes_sent"]
            ps.bytes_received = stats["bytes_received"]
            profile.protocol_stats[proto] = ps

        return profile

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        if self._client:
            self._client.close()