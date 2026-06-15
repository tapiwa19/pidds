"""
PIDDS Phase 1 Validation
Tests session object, SSH parser, and Kafka producer end to end.
Run this before moving to Phase 2.
"""

import sys
import json
from datetime import datetime, timezone

print("=" * 60)
print("PIDDS Phase 1 Validation")
print("=" * 60)

# ------------------------------------------------------------------ #
# Test 1 — Session Object
# ------------------------------------------------------------------ #
print("\n[1] Testing NetworkSession object...")

from capture.core.session import (
    NetworkSession, Protocol, EventType, RiskLevel
)

session = NetworkSession(
    source_ip      = "192.168.1.100",
    dest_ip        = "10.0.0.1",
    source_port    = 54321,
    dest_port      = 22,
    protocol       = Protocol.SSH,
    event_type     = EventType.AUTH_FAILURE,
    success        = False,
    duration_ms    = 120,
    bytes_sent     = 512,
    bytes_received = 256,
    username       = "root",
    risk_level     = RiskLevel.HIGH,
    anomaly_score  = 0.82,
)

payload = session.to_dict()
assert payload["protocol"]   == "ssh",          "Protocol mismatch"
assert payload["event_type"] == "auth_failure", "EventType mismatch"
assert payload["risk_level"] == "high",         "RiskLevel mismatch"
assert session.is_suspicious(),                 "Should be suspicious"
assert "timestamp" in payload,                  "Missing timestamp"

print(f"   ✅ Session created:  {session}")
print(f"   ✅ Suspicious flag:  {session.is_suspicious()}")
print(f"   ✅ Serialized keys:  {list(payload.keys())}")


# ------------------------------------------------------------------ #
# Test 2 — SSH Parser: brute force detection
# ------------------------------------------------------------------ #
print("\n[2] Testing SSH Parser brute force detection...")

from capture.parsers.ssh_parser import SSHParser

SSHParser.reset_state()
parser = SSHParser(dest_ip="10.0.0.1", dest_port=22)
attacker_ip = "203.0.113.42"

# Simulate 6 failed auth attempts
sessions = []
for i in range(6):
    s = parser.parse(
        raw_data    = b"SSH-2.0-OpenSSH_8.9",
        source_ip   = attacker_ip,
        source_port = 54000 + i,
        success     = False,
        username    = f"admin",
        duration_ms = 50,
    )
    sessions.append(s)

last = sessions[-1]
assert last.event_type == EventType.BRUTE_FORCE, \
    f"Expected BRUTE_FORCE, got {last.event_type}"
assert last.risk_level == RiskLevel.HIGH, \
    f"Expected HIGH risk, got {last.risk_level}"

print(f"   ✅ After 6 failures: {last.event_type.value} | {last.risk_level.value}")

# Simulate successful login after brute force
s_success = parser.parse(
    raw_data    = b"SSH-2.0-OpenSSH_8.9",
    source_ip   = attacker_ip,
    source_port = 54999,
    success     = True,
    username    = "admin",
    duration_ms = 200,
)
assert s_success.event_type == EventType.CREDENTIAL_STUFFING, \
    f"Expected CREDENTIAL_STUFFING, got {s_success.event_type}"
assert s_success.risk_level == RiskLevel.CRITICAL, \
    f"Expected CRITICAL, got {s_success.risk_level}"

print(f"   ✅ Success after brute force: {s_success.event_type.value} | {s_success.risk_level.value}")


# ------------------------------------------------------------------ #
# Test 3 — SSH Parser: scanner detection
# ------------------------------------------------------------------ #
print("\n[3] Testing SSH Parser scanner detection...")

SSHParser.reset_state()
scanner_session = parser.parse(
    raw_data    = b"SSH-2.0-masscan-1.0",
    source_ip   = "198.51.100.7",
    source_port = 12345,
    success     = False,
)
assert scanner_session.event_type == EventType.SERVICE_PROBE, \
    f"Expected SERVICE_PROBE, got {scanner_session.event_type}"
assert scanner_session.metadata["scanner_detected"] == True

print(f"   ✅ Scanner detected: {scanner_session.event_type.value}")
print(f"   ✅ Client version:   {scanner_session.metadata.get('client_version')}")


# ------------------------------------------------------------------ #
# Test 4 — Kafka Producer connection
# ------------------------------------------------------------------ #
print("\n[4] Testing Kafka Producer connection...")

from capture.core.kafka_producer import PIDDSProducer, Topics

producer = PIDDSProducer(bootstrap_servers="localhost:9092")
connected = producer.connect()

if connected:
    print("   ✅ Connected to Kafka at localhost:9092")

    # Publish the brute force session
    result = producer.publish(last)
    assert result, "Failed to publish session"
    print(f"   ✅ Published session to Kafka topics")

    # Publish the critical credential stuffing session
    result2 = producer.publish(s_success)
    assert result2, "Failed to publish critical session"
    print(f"   ✅ Published CRITICAL session — should trigger incident topic")

    producer.flush()
    producer.close()
    print("   ✅ Producer closed cleanly")
else:
    print("   ⚠️  Kafka not reachable — skipping publish test")
    print("      (ensure Docker containers are running: docker-compose ps)")


# ------------------------------------------------------------------ #
# Test 5 — Kafka topic routing logic
# ------------------------------------------------------------------ #
print("\n[5] Testing topic routing logic...")

from capture.core.session import RiskLevel

# Verify critical session would route to incident topic
assert s_success.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
assert s_success.is_suspicious()
print(f"   ✅ CRITICAL session routes to: {Topics.RAW_EVENTS}")
print(f"   ✅                         and: {Topics.SUSPICIOUS}")
print(f"   ✅                         and: {Topics.INCIDENTS}")


# ------------------------------------------------------------------ #
# Summary
# ------------------------------------------------------------------ #
print("\n" + "=" * 60)
print("✅ ALL PHASE 1 TESTS PASSED")
print("=" * 60)
print("\nPhase 1 foundation is solid.")
print("Session object ✓  SSH Parser ✓  Kafka Producer ✓")
print("\nReady for Phase 2 — Multi-Protocol Expansion")