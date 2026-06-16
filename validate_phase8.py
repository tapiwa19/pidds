import json
import numpy as np
from capture.core.ip_profile import IPProfile
from capture.core.session import NetworkSession, Protocol, EventType
from federation.federated_store import FederatedStore, ThreatSignature, NODE_ID

errors = []

def check(label, condition, got=None):
    if condition:
        print(f"   OK  {label}")
    else:
        msg = f"   FAIL {label}" + (f" - got {got}" if got else "")
        print(msg)
        errors.append(label)

print("=" * 55)
print("PIDDS Phase 8 - Federated Intelligence Layer")
print("=" * 55)
print(f"\n   Node ID: {NODE_ID}")

print("\n[1] Signature extraction...")
store = FederatedStore()
profile = IPProfile(ip_address="1.2.3.4")
for i in range(15):
    s = NetworkSession(source_ip="1.2.3.4", dest_ip="10.0.0.1",
        dest_port=22+i, protocol=Protocol.SSH,
        event_type=EventType.BRUTE_FORCE, success=False,
        username=f"user{i}")
    profile.ingest(s)
for i in range(5):
    s = NetworkSession(source_ip="1.2.3.4", dest_ip="10.0.0.1",
        dest_port=80, protocol=Protocol.HTTP,
        event_type=EventType.COMMAND_EXECUTED, success=True)
    profile.ingest(s)

check("Profile meets threshold", profile.kill_chain_stage >= 2, profile.kill_chain_stage)
sig = store.extract_signature(profile)
check("Signature extracted", sig is not None)
check("Node ID set", sig.node_id == NODE_ID)
check("Feature vector present", len(sig.feature_vector) > 0)
check("No raw IP in signature", "1.2.3.4" not in str(sig.to_dict()))
check("Attack type classified", sig.attack_type != "unknown", sig.attack_type)
check("Confidence > 0", sig.confidence > 0, sig.confidence)
print(f"   Attack type: {sig.attack_type}")
print(f"   Confidence:  {sig.confidence}")
print(f"   Stage:       {sig.kill_chain_stage}")

print("\n[2] Differential privacy check...")
store2 = FederatedStore()
sig2 = store2.extract_signature(profile)
v1 = np.array(sig.feature_vector)
v2 = np.array(sig2.feature_vector)
diff = np.abs(v1 - v2).mean()
check("DP noise applied", diff > 0, round(diff, 4))
check("Noise bounded", diff < 10.0, round(diff, 4))
print(f"   Average noise magnitude: {diff:.4f}")

print("\n[3] Receiving signatures from other nodes...")
store3 = FederatedStore()
foreign_sig = {
    "signature_id":     "test-foreign-001",
    "node_id":          "foreign-node-abc123",
    "created_at":       "2026-01-01T00:00:00+00:00",
    "feature_vector":   [1.0,0.5,0.3,0.8,2.0,1.0,0.0,1.0,
                         0.0,0.0,0.0,15.0,2.0,0.88,3.0,8.0,
                         2.0,1.0,3.0,0.2,0.9,0.9,0.1,0.0,0.0,0.0],
    "kill_chain_stage": 3,
    "protocols_used":   ["ssh","ftp","http"],
    "attack_type":      "apt_multi_protocol",
    "anomaly_score":    0.87,
    "confidence":       0.75,
    "total_events":     45,
    "duration_hours":   2.5,
}
check("Foreign signature accepted", store3.receive_signature(foreign_sig) == True)
check("Duplicate rejected", store3.receive_signature(foreign_sig) == False)
own = sig.to_dict()
own["node_id"] = NODE_ID
check("Own signature rejected", store3.receive_signature(own) == False)

print("\n[4] Global threat patterns...")
for i in range(3):
    store3.receive_signature({**foreign_sig,
        "signature_id": f"test-{i}", "node_id": f"node-{i}",
        "attack_type": "brute_force", "anomaly_score": 0.6+i*0.1,
        "kill_chain_stage": 2})
patterns = store3.get_global_threat_patterns()
check("Patterns generated", len(patterns["patterns"]) > 0)
check("Signature count tracked", patterns["total_signatures"] > 0)
check("Node count tracked", patterns["contributing_nodes"] > 0)
print(f"   Patterns: {[p['attack_type'] for p in patterns['patterns']]}")
print(f"   Total signatures: {patterns['total_signatures']}")
print(f"   Contributing nodes: {patterns['contributing_nodes']}")

print("\n[5] Outbound sharing...")
pending = store.get_pending_outbound()
check("Signatures ready to share", len(pending) > 0, len(pending))
check("No raw IPs in outbound", "1.2.3.4" not in json.dumps(pending))
print(f"   Outbound signatures: {len(pending)}")
stats = store.stats()
check("Stats available", stats["node_id"] == NODE_ID)
print(f"   Store stats: {stats}")

print("\n" + "=" * 55)
if not errors:
    print("ALL PHASE 8 TESTS PASSED")
    print("Federated Intelligence Layer verified")
    print("Ready for Phase 9 - Hardening and Packaging")
else:
    print(f"FAILED: {len(errors)} test(s)")
    for e in errors: print(f"  - {e}")
print("=" * 55)
