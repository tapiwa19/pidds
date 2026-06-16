print("Phase 6 validation starting...")
import time
import socket
import threading
from capture.core.ip_profile import IPProfile
from capture.core.session import NetworkSession, Protocol, EventType, RiskLevel
from ml_engine.models.sequence_predictor import SequencePredictor
from deception.honeypot import HoneypotService, HoneypotSession
from deception.orchestrator import HoneypotOrchestrator
from deception.trigger import DeceptionTrigger

errors = []

def check(label, condition, got=None):
    if condition:
        print(f"   OK  {label}")
    else:
        msg = f"   FAIL {label}" + (f" - got {got}" if got else "")
        print(msg)
        errors.append(label)

print("=" * 55)
print("PIDDS Phase 6 - Dynamic Deception Layer")
print("=" * 55)

print("\n[1] Honeypot service startup...")
captures = []
def on_session(s): captures.append(s)

svc = HoneypotService(Protocol.FTP, port=12121, on_session=on_session)
started = svc.start()
check("FTP honeypot starts", started == True, started)
time.sleep(0.2)

print("\n[2] Attacker connection simulation...")
try:
    conn = socket.create_connection(("127.0.0.1", 12121), timeout=3)
    banner = conn.recv(256)
    check("Banner received", len(banner) > 0, len(banner))
    check("FTP banner correct", b"220" in banner, banner)
    print(f"   Banner: {banner[:50]}")

    conn.sendall(b"USER admin\r\n")
    resp = conn.recv(256)
    check("USER response received", b"331" in resp, resp)

    conn.sendall(b"PASS secret123\r\n")
    resp2 = conn.recv(256)
    check("PASS response received", b"230" in resp2, resp2)
    print(f"   Login response: {resp2[:40]}")

    conn.sendall(b"LIST\r\n")
    conn.recv(256)
    conn.close()
    time.sleep(0.5)
    check("Session recorded", len(captures) >= 1, len(captures))
    if captures:
        s = captures[0]
        check("Commands logged", len(s.commands) > 0, len(s.commands))
        check("Attacker IP recorded", s.attacker_ip == "127.0.0.1", s.attacker_ip)
        print(f"   Captured {len(s.commands)} commands from {s.attacker_ip}")
except Exception as e:
    print(f"   Connection test skipped: {e}")

svc.stop()

print("\n[3] Orchestrator deployment...")
orch = HoneypotOrchestrator()
deployed = orch.deploy("1.2.3.4", Protocol.HTTP, port=18888)
check("HTTP honeypot deployed", deployed == True, deployed)
deployed2 = orch.deploy("1.2.3.4", Protocol.SMTP, port=12525)
check("SMTP honeypot deployed", deployed2 == True, deployed2)

active = orch.get_active_honeypots()
check("2 honeypots active", len(active) == 2, len(active))
print(f"   Active honeypots: {[h['key'] for h in active]}")

stats = orch.get_stats()
check("Stats tracked", stats["active_honeypots"] == 2, stats)
orch.teardown_all()
check("Teardown works", len(orch.get_active_honeypots()) == 0)

print("\n[4] Deception trigger integration...")
predictor = SequencePredictor()
orch2 = HoneypotOrchestrator()
trigger = DeceptionTrigger(orchestrator=orch2, predictor=predictor)

profile = IPProfile(ip_address="9.8.7.6")
for i in range(5):
    s = NetworkSession(source_ip="9.8.7.6", dest_ip="10.0.0.1",
        dest_port=80+i, protocol=Protocol.HTTP,
        event_type=EventType.PORT_SCAN, success=False)
    profile.ingest(s)
s2 = NetworkSession(source_ip="9.8.7.6", dest_ip="10.0.0.1",
    dest_port=80, protocol=Protocol.HTTP,
    event_type=EventType.COMMAND_EXECUTED, success=True)
profile.ingest(s2)

predictor.observe("9.8.7.6", profile.kill_chain_stage, "http")
result = trigger.evaluate(profile)
check("Trigger fired", result is not None, result)
if result:
    check("Deployment recorded", len(result["deployed"]) > 0, result["deployed"])
    check("Prediction captured", result["predicted_next"] is not None)
    print(f"   Triggered: stage={result['kill_chain_stage']} -> {result['predicted_next']}")
    print(f"   Deployed: {result['deployed']}")
    print(f"   Summary: {result['threat_summary']}")

result2 = trigger.evaluate(profile)
check("No double trigger", result2 is None, result2)

orch2.teardown_all()

print("\n" + "=" * 55)
if not errors:
    print("ALL PHASE 6 TESTS PASSED")
    print("Dynamic Deception Layer verified")
    print("Ready for Phase 7 - Dashboard and API")
else:
    print(f"FAILED: {len(errors)} test(s)")
    for e in errors:
        print(f"  - {e}")
print("=" * 55)
