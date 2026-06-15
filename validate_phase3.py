print("Phase 3 validation starting...")

from capture.core.ip_profile import IPProfile, KILL_CHAIN_STAGES
from capture.core.profile_store import RedisProfileStore
from capture.core.behavioral_engine import BehavioralEngine
from capture.core.session import NetworkSession, Protocol, EventType, RiskLevel

errors = []

def check(label, condition, got=None):
    if condition:
        print(f"   OK  {label}")
    else:
        msg = f"   FAIL {label}" + (f" - got {got}" if got else "")
        print(msg)
        errors.append(label)

print("=" * 55)
print("PIDDS Phase 3 - Behavioral Fingerprinting")
print("=" * 55)

# Test 1 - IPProfile ingestion
print("\n[1] IPProfile ingestion...")
profile = IPProfile(ip_address="1.2.3.4")

s1 = NetworkSession(source_ip="1.2.3.4", dest_ip="10.0.0.1", dest_port=22,
    protocol=Protocol.SSH, event_type=EventType.PORT_SCAN, success=False)
s2 = NetworkSession(source_ip="1.2.3.4", dest_ip="10.0.0.1", dest_port=21,
    protocol=Protocol.FTP, event_type=EventType.SERVICE_PROBE, success=False)
s3 = NetworkSession(source_ip="1.2.3.4", dest_ip="10.0.0.1", dest_port=23,
    protocol=Protocol.TELNET, event_type=EventType.AUTH_ATTEMPT, success=False)

profile.ingest(s1)
profile.ingest(s2)
profile.ingest(s3)

check("3 events tracked", profile.total_events == 3, profile.total_events)
check("3 protocols seen", len(profile.total_protocols) == 3, profile.total_protocols)
check("Kill chain advanced", profile.kill_chain_stage >= 1, profile.kill_chain_stage)
check("Anomaly score > 0", profile.anomaly_score > 0, profile.anomaly_score)
print(f"      Profile: {profile}")

# Test 2 - Full kill chain progression
print("\n[2] Kill chain progression...")
profile2 = IPProfile(ip_address="5.6.7.8")

events = [
    (Protocol.HTTP,   EventType.SERVICE_PROBE,    False),
    (Protocol.HTTP,   EventType.COMMAND_EXECUTED, True),
    (Protocol.FTP,    EventType.EXFILTRATION,     True),
]
for proto, etype, success in events:
    s = NetworkSession(source_ip="5.6.7.8", dest_ip="10.0.0.1",
        protocol=proto, event_type=etype, success=success)
    profile2.ingest(s)

check("Kill chain stage 4 reached", profile2.kill_chain_stage >= 4, profile2.kill_chain_stage)
check("IP flagged", profile2.is_flagged == True, profile2.is_flagged)
check("Risk CRITICAL", profile2.risk_level == RiskLevel.CRITICAL, profile2.risk_level)
check("Next action predicted", profile2.predicted_next is not None, profile2.predicted_next)
print(f"      Predicted next: {profile2.predicted_next}")

# Test 3 - Redis store
print("\n[3] Redis Profile Store...")
store = RedisProfileStore()
connected = store.connect()

if connected:
    store.flush_all()
    saved = store.save(profile2)
    check("Profile saved to Redis", saved == True, saved)

    loaded = store.get("5.6.7.8")
    check("Profile loaded from Redis", loaded is not None)
    check("Kill chain preserved", loaded.kill_chain_stage == profile2.kill_chain_stage, loaded.kill_chain_stage)
    check("Risk level preserved", loaded.risk_level == profile2.risk_level, loaded.risk_level)
    check("Flagged state preserved", loaded.is_flagged == True, loaded.is_flagged)

    flagged = store.get_flagged_ips()
    check("Flagged IPs list works", "5.6.7.8" in flagged, flagged)

    store.flush_all()
    print("   OK  Redis store verified and cleaned")
else:
    print("   WARN Redis not available - skipping store tests")

# Test 4 - Behavioral engine
print("\n[4] Behavioral Engine...")
store2 = RedisProfileStore()
store2.connect()
store2.flush_all()

alerts_fired = []
def alert_callback(alert, profile):
    alerts_fired.append(alert)

engine = BehavioralEngine(store=store2, on_alert=alert_callback)

attacker = "9.8.7.6"
sessions = [
    NetworkSession(source_ip=attacker, dest_ip="10.0.0.1", dest_port=80,
        protocol=Protocol.HTTP, event_type=EventType.PORT_SCAN, success=False),
    NetworkSession(source_ip=attacker, dest_ip="10.0.0.1", dest_port=80,
        protocol=Protocol.HTTP, event_type=EventType.COMMAND_EXECUTED, success=True),
    NetworkSession(source_ip=attacker, dest_ip="10.0.0.1", dest_port=21,
        protocol=Protocol.FTP, event_type=EventType.EXFILTRATION, success=True),
]

final_profile = None
for s in sessions:
    final_profile = engine.process(s)

check("Engine processed 3 sessions", engine.stats["sessions_processed"] == 3, engine.stats)
check("Alerts fired", engine.stats["alerts_fired"] > 0, engine.stats["alerts_fired"])
check("Final profile is CRITICAL", final_profile.risk_level == RiskLevel.CRITICAL, final_profile.risk_level)
check("Kill chain detected", final_profile.kill_chain_stage >= 4, final_profile.kill_chain_stage)

top = engine.get_top_threats(limit=5)
check("Top threats query works", len(top) > 0, top)
print(f"      Engine stats: {engine.stats}")

store2.flush_all()

print("\n" + "=" * 55)
if not errors:
    print("ALL PHASE 3 TESTS PASSED")
    print("Behavioral Fingerprinting Engine verified")
    print("Ready for Phase 4 - Machine Learning Core")
else:
    print(f"FAILED: {len(errors)} test(s)")
    for e in errors:
        print(f"  - {e}")
print("=" * 55)
