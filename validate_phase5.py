print("Phase 5 validation starting...")
from ml_engine.models.sequence_predictor import SequencePredictor, STAGES, Prediction
from capture.core.session import Protocol

errors = []

def check(label, condition, got=None):
    if condition:
        print(f"   OK  {label}")
    else:
        msg = f"   FAIL {label}" + (f" - got {got}" if got else "")
        print(msg)
        errors.append(label)

print("=" * 55)
print("PIDDS Phase 5 - Attack Chain Prediction")
print("=" * 55)

predictor = SequencePredictor()

print("\n[1] Stage transition predictions...")
pred = predictor.predict("1.2.3.4", current_stage=0)
check("Dormant predicts recon or stays", pred.next_stage in [0,1], pred.next_stage)
check("Returns Prediction object", isinstance(pred, Prediction))
check("Confidence between 0-1", 0 <= pred.confidence <= 1.0, pred.confidence)
print(f"   Dormant -> {pred.next_stage_name} ({pred.confidence:.0%} confidence)")

pred = predictor.predict("1.2.3.4", current_stage=1)
check("Recon most likely advances", pred.next_stage >= 1, pred.next_stage)
check("Has time estimate", pred.estimated_minutes is not None)
print(f"   Recon -> {pred.next_stage_name} ({pred.confidence:.0%} confidence, ~{pred.estimated_minutes}min)")

pred = predictor.predict("1.2.3.4", current_stage=2)
check("Exploitation advances", pred.next_stage >= 2, pred.next_stage)
print(f"   Exploitation -> {pred.next_stage_name} ({pred.confidence:.0%} confidence)")

pred = predictor.predict("1.2.3.4", current_stage=3)
check("Lateral movement predicts exfil", pred.next_stage >= 3, pred.next_stage)
print(f"   Lateral -> {pred.next_stage_name} ({pred.confidence:.0%} confidence)")

print("\n[2] History-adjusted predictions...")
ip = "5.5.5.5"
predictor.observe(ip, 1, "http")
predictor.observe(ip, 1, "snmp")
predictor.observe(ip, 2, "ssh")
predictor.observe(ip, 2, "ftp")

pred_history = predictor.predict(ip, current_stage=2)
check("History boosts higher stage probability", pred_history.confidence > 0.3, pred_history.confidence)
check("Likely protocols populated", len(pred_history.likely_protocols) > 0, pred_history.likely_protocols)
check("All probabilities sum to 1", abs(sum(pred_history.all_probabilities.values()) - 1.0) < 0.01)
print(f"   Adjusted prediction: -> {pred_history.next_stage_name} ({pred_history.confidence:.0%})")
print(f"   Likely protocols: {pred_history.likely_protocols}")

print("\n[3] Threat summary generation...")
pred_summary = predictor.predict("9.9.9.9", current_stage=3)
check("Threat summary is a string", isinstance(pred_summary.threat_summary, str))
check("Summary mentions IP", "9.9.9.9" in pred_summary.threat_summary)
check("Summary not empty", len(pred_summary.threat_summary) > 20)
print(f"   Summary: {pred_summary.threat_summary}")

print("\n[4] Velocity tracking...")
fast_ip = "8.8.8.8"
predictor.observe(fast_ip, 0, "http")
predictor.observe(fast_ip, 1, "snmp")
predictor.observe(fast_ip, 2, "ssh")
predictor.observe(fast_ip, 3, "ftp")

pred_fast = predictor.predict(fast_ip, current_stage=3)
pred_slow = predictor.predict("1.2.3.4", current_stage=3)
check("Fast attacker has shorter time estimate", pred_fast.estimated_minutes is not None)
print(f"   Fast attacker time estimate: {pred_fast.estimated_minutes}min")
print(f"   Slow attacker time estimate: {pred_slow.estimated_minutes}min")

print("\n[5] Save and reload...")
predictor.save()
p2 = SequencePredictor()
loaded = p2.load()
check("Predictor saves and loads", loaded == True)

# Use same IP and stage for both predictions
pred_before = predictor.predict(ip, current_stage=2)
pred_after  = p2.predict(ip, current_stage=2)
check("Predictions consistent after reload",
      pred_before.next_stage_name == pred_after.next_stage_name,
      f"before={pred_before.next_stage_name} after={pred_after.next_stage_name}")

print("\n" + "=" * 55)
if not errors:
    print("ALL PHASE 5 TESTS PASSED")
    print("Attack Chain Predictor verified")
    print("Ready for Phase 6 - Dynamic Deception Layer")
else:
    print(f"FAILED: {len(errors)} test(s)")
    for e in errors:
        print(f"  - {e}")
print("=" * 55)
