"""
PIDDS - Model Trainer
Generates synthetic baseline traffic profiles and trains
the Isolation Forest anomaly detector.

In production this trains on real captured traffic.
For bootstrap we generate realistic synthetic data covering
normal behavior patterns so the model knows what legitimate
traffic looks like before it sees any real data.
"""

import random
import logging
import numpy as np
from datetime import datetime, timezone, timedelta

from capture.core.ip_profile import IPProfile
from capture.core.session import (
    NetworkSession, Protocol, EventType, RiskLevel
)
from ml_engine.models.anomaly_detector import AnomalyDetector

logger  = logging.getLogger(__name__)
random.seed(42)
np.random.seed(42)


def generate_normal_profile(ip: str) -> IPProfile:
    """
    Simulate a normal user or server IP.
    Low port diversity, few protocols, low failure rates.
    """
    profile = IPProfile(ip_address=ip)

    # Normal IPs use 1-3 protocols
    protocols = random.choices(
        [Protocol.SSH, Protocol.HTTP, Protocol.SMTP, Protocol.FTP],
        k=random.randint(1, 3)
    )

    for proto in protocols:
        # Normal = few events, low failure rate
        for _ in range(random.randint(2, 15)):
            success = random.random() > 0.1  # 90% success rate
            s = NetworkSession(
                source_ip   = ip,
                dest_ip     = "10.0.0.1",
                dest_port   = _port_for_protocol(proto),
                protocol    = proto,
                event_type  = EventType.AUTH_SUCCESS if success else EventType.AUTH_FAILURE,
                success     = success,
                bytes_sent  = random.randint(100, 5000),
                bytes_received = random.randint(100, 10000),
                duration_ms = random.randint(50, 500),
                username    = "admin",  # single consistent username
            )
            profile.ingest(s)

    return profile


def generate_attack_profile(ip: str, attack_type: str) -> IPProfile:
    """
    Simulate various attacker behaviors.
    High port diversity, many protocols, high failure rates.
    """
    profile = IPProfile(ip_address=ip)

    if attack_type == "brute_force":
        for i in range(random.randint(20, 50)):
            success = i == random.randint(45, 49)  # success only at end
            s = NetworkSession(
                source_ip   = ip,
                dest_ip     = "10.0.0.1",
                dest_port   = 22,
                protocol    = Protocol.SSH,
                event_type  = EventType.CREDENTIAL_STUFFING if success else EventType.BRUTE_FORCE,
                success     = success,
                username    = f"user_{random.randint(0, 1000)}",
            )
            profile.ingest(s)

    elif attack_type == "scanner":
        for port in random.sample(range(1, 1024), random.randint(50, 200)):
            s = NetworkSession(
                source_ip   = ip,
                dest_ip     = "10.0.0.1",
                dest_port   = port,
                protocol    = Protocol.HTTP,
                event_type  = EventType.PORT_SCAN,
                success     = False,
            )
            profile.ingest(s)

    elif attack_type == "apt":
        # Advanced persistent threat — multi-stage kill chain
        stages = [
            (Protocol.HTTP,   EventType.PORT_SCAN,       False),
            (Protocol.SNMP,   EventType.SERVICE_PROBE,   False),
            (Protocol.SSH,    EventType.BRUTE_FORCE,     False),
            (Protocol.SSH,    EventType.CREDENTIAL_STUFFING, True),
            (Protocol.FTP,    EventType.EXFILTRATION,    True),
        ]
        for proto, etype, success in stages:
            for _ in range(random.randint(2, 8)):
                s = NetworkSession(
                    source_ip   = ip,
                    dest_ip     = "10.0.0.1",
                    dest_port   = _port_for_protocol(proto),
                    protocol    = proto,
                    event_type  = etype,
                    success     = success,
                    username    = f"admin_{random.randint(0, 100)}",
                )
                profile.ingest(s)

    return profile


def generate_training_dataset(
    normal_count:   int = 300,
    attack_count:   int = 50,
) -> tuple[list[IPProfile], list[int]]:
    """
    Generate a mixed dataset for training.
    Returns (profiles, labels) where label 0=normal, 1=attack.
    Labels are NOT used for Isolation Forest training (unsupervised)
    but are useful for evaluating model performance afterward.
    """
    profiles    = []
    labels      = []

    logger.info(f"Generating {normal_count} normal profiles...")
    for i in range(normal_count):
        ip      = f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        profile = generate_normal_profile(ip)
        profiles.append(profile)
        labels.append(0)

    logger.info(f"Generating {attack_count} attack profiles...")
    attack_types = ["brute_force", "scanner", "apt"]
    for i in range(attack_count):
        ip          = f"192.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        attack_type = random.choice(attack_types)
        profile     = generate_attack_profile(ip, attack_type)
        profiles.append(profile)
        labels.append(1)

    # Shuffle
    combined = list(zip(profiles, labels))
    random.shuffle(combined)
    profiles, labels = zip(*combined)

    return list(profiles), list(labels)


def _port_for_protocol(proto: Protocol) -> int:
    return {
        Protocol.SSH:   22,
        Protocol.FTP:   21,
        Protocol.HTTP:  80,
        Protocol.HTTPS: 443,
        Protocol.SMTP:  25,
        Protocol.SNMP:  161,
        Protocol.TELNET: 23,
    }.get(proto, 80)


def train_and_evaluate(save: bool = True) -> dict:
    """
    Full training pipeline.
    Generates data, trains model, evaluates on labeled data.
    """
    print("Generating training dataset...")
    profiles, labels = generate_training_dataset(
        normal_count=300,
        attack_count=50
    )
    print(f"Dataset: {len(profiles)} profiles ({labels.count(0)} normal, {labels.count(1)} attack)")

    detector = AnomalyDetector()

    print("Training Isolation Forest...")
    stats = detector.train(profiles, contamination=0.15)
    print(f"Training complete: {stats}")

    # Evaluate — score all profiles and see how well we separate attacks
    print("Evaluating model...")
    scores  = detector.score_batch(profiles)
    labels  = np.array(labels)

    normal_scores   = scores[labels == 0]
    attack_scores   = scores[labels == 1]

    eval_results = {
        "normal_mean_score":    float(np.mean(normal_scores)),
        "attack_mean_score":    float(np.mean(attack_scores)),
        "separation_delta":     float(np.mean(attack_scores) - np.mean(normal_scores)),
        "normal_p95":           float(np.percentile(normal_scores, 95)),
        "attack_p5":            float(np.percentile(attack_scores, 5)),
    }

    print(f"Normal traffic mean score:  {eval_results['normal_mean_score']:.3f}")
    print(f"Attack traffic mean score:  {eval_results['attack_mean_score']:.3f}")
    print(f"Separation delta:           {eval_results['separation_delta']:.3f}")

    if save:
        detector.save()
        print("Model saved to disk")

    return {**stats, **eval_results, "detector": detector}