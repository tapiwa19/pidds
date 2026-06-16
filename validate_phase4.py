print("Phase 4 validation starting...")
import numpy as np
from capture.core.ip_profile import IPProfile
from capture.core.session import NetworkSession, Protocol, EventType, RiskLevel
from ml_engine.features.extractor import FeatureExtractor, FEATURE_DIM
from ml_engine.models.anomaly_detector import AnomalyDetector
from ml_engine.training.trainer import generate_normal_profile, generate_attack_profile, train_and_evaluate

errors = []

def check(label, condition, got=None):
    if condition:
        print(f"   OK  {label}")
    else:
        msg = f"   FAIL {label}" + (f" - got {got}" if got else "")
        print(msg)
        errors.append(label)

print("=" * 55)
print("PIDDS Phase 4 - Machine Learning Core")
print("=" * 55)

print("\n[1] Feature Extractor...")
extractor = FeatureExtractor()
profile = IPProfile(ip_address="1.2.3.4")
for i in range(10):
    s = NetworkSession(source_ip="1.2.3.4", dest_ip="10.0.0.1",
        dest_port=22+i, protocol=Protocol.SSH,
        event_type=EventType.BRUTE_FORCE, success=False,
        username=f"user{i}")
    profile.ingest(s)

features = extractor.extract(profile)
check(f"Feature vector shape = {FEATURE_DIM}", len(features) == FEATURE_DIM, len(features))
check("No NaN values", not np.isnan(features).any(), features)
check("No negative values", (features >= 0).all(), features.min())
check("Failed auths captured", features[11] > 0, features[11])
print(f"   Feature vector (first 10): {features[:10].round(3)}")

print("\n[2] Training Pipeline...")
results = train_and_evaluate(save=True)
check("Model trained", results is not None)
check("Attack score > normal score", results["attack_mean_score"] > results["normal_mean_score"],
      f"attack={results['attack_mean_score']:.3f} normal={results['normal_mean_score']:.3f}")
check("Positive separation", results["separation_delta"] > 0, results["separation_delta"])
print(f"   Separation delta: {results['separation_delta']:.3f}")

print("\n[3] Model Scoring...")
detector = results["detector"]

normal  = generate_normal_profile("192.168.1.100")
attack  = generate_attack_profile("10.10.10.10", "apt")

n_score = detector.score(normal)
a_score = detector.score(attack)

check("Normal score < 0.7", n_score < 0.7, round(n_score, 3))
check("Attack score > normal score", a_score > n_score,
      f"attack={a_score:.3f} normal={n_score:.3f}")
print(f"   Normal IP score:  {n_score:.3f}")
print(f"   APT attack score: {a_score:.3f}")

print("\n[4] Model Persistence...")
detector2 = AnomalyDetector()
loaded = detector2.load()
check("Model loads from disk", loaded == True)
check("Loaded model can score", detector2.score(attack) > 0)

n2 = detector2.score(normal)
a2 = detector2.score(attack)
check("Scores consistent after reload", abs(n2 - n_score) < 0.01, f"{n2:.3f} vs {n_score:.3f}")
print(f"   Reloaded model status: {detector2.status}")

print("\n" + "=" * 55)
if not errors:
    print("ALL PHASE 4 TESTS PASSED")
    print("ML Core verified - Isolation Forest trained and scoring")
    print("Ready for Phase 5 - Attack Chain Prediction")
else:
    print(f"FAILED: {len(errors)} test(s)")
    for e in errors:
        print(f"  - {e}")
print("=" * 55)
