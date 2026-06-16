\# PIDDS

\## Predictive Intrusion Detection \& Deception System



A production-grade network security platform that detects, predicts, and actively deceives attackers across 6 protocols using machine learning and behavioral fingerprinting.



\---



\## What makes PIDDS different



Most IDS tools detect attacks after they happen. PIDDS predicts what an attacker will do next — and deploys honeypots on those exact services before the attacker gets there.



| Capability | PIDDS | Traditional IDS |

|---|---|---|

| Cross-protocol behavioral fingerprinting | ✅ | ❌ |

| Kill chain stage prediction | ✅ | ❌ |

| Automatic honeypot deployment | ✅ | ❌ |

| ML anomaly scoring | ✅ | Partial |

| Federated threat intelligence | ✅ | ❌ |

| Explainable alerts | ✅ | ❌ |



\---



\## Architecture

Network Traffic



│



▼



Protocol Parsers (Python)



SSH · FTP · Telnet · HTTP · SMTP · SNMP



│



▼



Kafka Pipeline



│



▼



Behavioral Engine (Python)



Cross-protocol IP profiling · Kill chain detection



│



├──► ML Engine (scikit-learn)



│    Isolation Forest anomaly scoring



│    MITRE ATT\&CK sequence prediction



│



├──► Deception Layer (Python)



│    Dynamic honeypot deployment



│



├──► Federation Layer (Python)



│    Differential privacy · Signature sharing



│



└──► Go API + WebSocket



Professional dashboard



\---



\## Quick Start



\*\*Requirements:\*\* Python 3.11+, Go 1.22+, Docker Desktop



```powershell

\# Clone and start

git clone <your-repo>

cd pidds

.\\start.ps1

```



\---



\## Protocols Monitored



| Protocol | Port | Detects |

|---|---|---|

| SSH | 22 | Brute force, credential stuffing, scanner fingerprinting |

| FTP | 21 | Anonymous login, bounce attacks, exfiltration |

| Telnet | 23 | Cleartext credentials, command injection, reverse shells |

| HTTP/S | 80/443 | SQLi, directory traversal, XSS, web scanning |

| SMTP | 25 | Open relay abuse, spam campaigns, brute force |

| SNMP | 161 | Community string brute force, MIB walking, write operations |



\---



\## Kill Chain Stages



Dormant → 1. Reconnaissance → 2. Exploitation



→ 3. Lateral Movement → 4. Exfiltration → 5. Impact





PIDDS tracks every IP through these stages in real time and predicts the next move using MITRE ATT\&CK transition probabilities.



\---



\## ML Model



\- \*\*Algorithm:\*\* Isolation Forest (unsupervised)

\- \*\*Features:\*\* 26 behavioral features per IP

\- \*\*Separation:\*\* Normal 0.16 vs Attack 0.65 mean anomaly score

\- \*\*Retraining:\*\* Automatic every 24 hours on new traffic



\---



\## Federation



Each PIDDS deployment can anonymously contribute threat signatures to a shared intelligence network. Raw IPs never leave the node. Differential privacy (ε=0.5) is applied to all feature vectors before sharing.



\---



\## API Endpoints



| Method | Endpoint | Description |

|---|---|---|

| GET | /health | System health check |

| GET | /api/stats | Aggregate statistics |

| GET | /api/threats | All flagged IPs |

| GET | /api/threats/top | Top 20 by anomaly score |

| GET | /api/profile/:ip | Full behavioral profile |

| POST | /api/alert | Inject alert (testing) |

| WS | /ws | Live event feed |



\---



\## Phase Roadmap



\- ✅ Phase 1 — Foundation \& Kafka pipeline

\- ✅ Phase 2 — Multi-protocol parsers

\- ✅ Phase 3 — Behavioral fingerprinting engine

\- ✅ Phase 4 — ML Core (Isolation Forest)

\- ✅ Phase 5 — Attack chain prediction

\- ✅ Phase 6 — Dynamic deception layer

\- ✅ Phase 7 — Go API \& professional dashboard

\- ✅ Phase 8 — Federated intelligence

\- ✅ Phase 9 — Hardening \& packaging

