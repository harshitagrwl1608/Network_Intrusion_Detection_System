# NetGuard IDS — Python Package (`ids_project`)

This directory contains the core application package for **NetGuard IDS**.

For complete system documentation, architecture guides, evaluation reports, and contributor workflows, please refer to the root [**README.md**](../README.md) and the [**docs/**](../docs/) directory.

---

## Package Architecture & Layout

```
ids_project/
├── main.py                  # IDS runtime entry point (sniffer + analyzer + dashboard threads)
├── config.py                # Centralized configuration with environment variable overrides
├── requirements.txt         # Package dependencies (Scapy, Flask, Pandas, requests, etc.)
│
├── analytics/               # Statistical baselining & non-blocking reverse DNS
│   ├── baselines.py         # BaselineEngine & BaselineCollector (Rolling Median, MAD, EWMA)
│   └── reverse_dns.py       # Bounded LRU ReverseDNSResolver with background workers
│
├── capture/
│   ├── sniffer.py           # AF_PACKET hybrid capture, binary _fast_extract, Scapy fallback & PCAP replay
│   └── metrics.py           # Lock-free live capture, adaptive mode, and ring-buffer latency metrics
│
├── engine/
│   ├── rules.py             # 23 evidence-driven detection rules + RuleEngine orchestrator
│   ├── rule_metadata.py     # Authoritative metadata registry for all 23 detection rules
│   ├── http_parser.py       # Application-aware HTTP/1.x parsing layer for DPI context
│   ├── dns_allowlist.py     # CISA .gov + CIRCL MISP verified DNS_FREQ allowlist & anti-evasion filter
│   └── blocklist.py         # abuse.ch Feodo Tracker threat intelligence loader
│
├── forensics/               # Deep network traffic forensics & sandboxed replay
│   ├── flow_tracker.py      # Bidirectional 5-tuple flow tracker, deferred raw_hex & delta flushes
│   ├── kql_parser.py        # KQL query parser with CIDR subnet matching & safe SQL binding
│   ├── pcap_retention.py    # Rotating libpcap ring buffer with SHA-256 integrity & quota pruning
│   └── offline_analyzer.py  # Sandboxed background PCAP replay engine (zero live DB contamination)
│
├── notifications/           # Multi-channel asynchronous alerting & report delivery
│   ├── providers.py         # Adapters for SMTP (STARTTLS/SSL/none), Telegram, Webhook (HMAC), SMS
│   ├── outbox.py            # Durable claim-based outbox worker with cooldown deduplication
│   ├── email_render.py      # HTML/plain-text alert & report email rendering
│   ├── email_utils.py       # Recipient parsing, validation, and header-injection protection
│   └── report_delivery.py   # Confined report attachment generation & pruning
│
├── parallel/                # High-throughput parallel processing pipeline
│   ├── profile.py           # Hardware discovery (cores, cgroups, RAM) & dynamic thread/process scaling
│   └── pipeline.py          # ParallelCapturePipeline with bounded ParallelReorderBuffer
│
├── reports/                 # Multi-format report generator
│   └── generator.py         # 9 report types (Daily, Weekly, Monthly, Incident, PCAP, etc.) in HTML/JSON/CSV
│
├── storage/
│   ├── db.py                # SQLite WAL / PostgreSQL storage layer with disk spooling
│   ├── crypto.py            # Fail-closed versioned credential encryption (enc:v1 / enc:v2)
│   └── forensics_db.py      # Forensics schemas (flows, packet_events, cases, outbox, audit_log)
│
├── analysis/
│   └── aggregator.py        # Plain-language narrative generator & threat rating engine
│
├── dashboard/
│   ├── app.py               # Flask REST API (WAL per-thread DB, non-blocking GeoIP/rDNS, SSE, 10 workspaces)
│   ├── templates/           # Jinja2 HTML templates for the SOC dashboard (collapsible sidebar SPA)
│   └── static/              # CSS stylesheets and client-side visualization scripts
│
├── evaluation/
│   ├── replay.py            # Deterministic PCAP replay engine (ReplayClock + ReplayTrackingEngine)
│   ├── run_eval.py          # Synthetic scenario evaluation (42 attack scenarios + benign check)
│   └── reporting/           # Single-source-of-truth reporting standard (contract, builder, validator)
│
├── tests/                   # 1,084 passed locally (1,078 CI without Chrome), 630 subtests
│
└── data/                    # Synthetic PCAP fixtures, threat intel & cached verified DNS allowlist
```

---

## Quick Reference Commands

Execute these commands from the repository root:

```bash
# 1. Activate virtual environment
source ids_project/.venv/bin/activate

# 2. Run test suite
python3 -m pytest ids_project/tests -q

# 3. Run synthetic scenario evaluation (42 scenarios)
python3 ids_project/evaluation/run_eval.py

# 4. Replay a PCAP file offline
python3 -m ids_project.evaluation.replay --pcap path/to/capture.pcap --db /tmp/alerts.db

# 5. Start live IDS monitoring (requires root / CAP_NET_RAW; DASHBOARD_HOST=127.0.0.1 default)
cd ids_project && sudo python3 main.py

# 6. Or split sniffer and dashboard across two processes (SQLite WAL mode)
cd ids_project && sudo python3 main.py --sniffer-only
cd ids_project && python3 main.py --dashboard-only
```

---

## Performance & Speed Highlights

- **Fast Extraction (`capture/sniffer.py`):** `_fast_extract` achieves **43.9k–53.3k pps** (**10.7x–13.6x** faster than Scapy `_extract`) and `_hybrid_extract_raw` achieves **44.0k–50.4k pps** (**11.2x–12.3x** faster) while seamlessly falling back to Scapy for fragmented IP packets and IPv6 extension headers.
- **Parallel & Replay Throughput:** On 12,000-packet `benchmark/live_12k/traffic.pcap` with `ReplayClock` and all 23 rules active, fast binary sequential replay reaches **4,666.4 pps** (**5.00x** vs Scapy) and 3-worker `ParallelCapturePipeline` reaches **5,603.9 pps** (**6.01x** vs Scapy).
- **Live Hot-Path Latency:** The `AF_PACKET` hybrid loop reduces average per-packet pipeline latency (`Extract + FlowTracker + 23 Rules`) from `385.1 µs` to `172.6 µs` and p95 latency from `803.7 µs` to `178.7 µs` (**4.50x** tail latency improvement).
- See [Parallel Performance Scaling Guide](../docs/PARALLEL_PERFORMANCE_GUIDE.md) and [Evaluation Results](../docs/EVALUATION_RESULTS.md) for full methodology and tables.

---

## Authoritative Documentation Links

- 🏛️ [System Architecture](../docs/ARCHITECTURE.md)
- 🚀 [Installation and Usage Guide](../docs/INSTALLATION_AND_USAGE.md)
- ⚙️ [Configuration Reference](../docs/CONFIGURATION.md)
- 🔍 [Detection Engine Reference (23 Rules & 18 DPI Signatures)](../docs/DETECTION_ENGINE.md)
- 🧪 [Testing & Dataset Sources](../docs/TESTING_AND_DATA_SOURCES.md)
- 📊 [Evaluation Results & Methodology](../docs/EVALUATION_RESULTS.md)
- 🛠️ [Development Workflow & Rule Authoring](../docs/DEVELOPMENT_WORKFLOW.md)
- 🔧 [Troubleshooting & Operational FAQ](../docs/TROUBLESHOOTING.md)
- 🛡️ [SOC Dashboard & Forensics Guide](../docs/DASHBOARD_AND_FORENSICS_GUIDE.md)
- ⚡ [Parallel Performance Scaling Guide](../docs/PARALLEL_PERFORMANCE_GUIDE.md)
- 📦 [PCAP Retention, Slicing & Offline Replay](../docs/PCAP_ANALYSIS_AND_RETENTION.md)
- 🔔 [Multi-Channel Notification Integrations](../docs/NOTIFICATION_INTEGRATIONS.md)
- 🏆 [SOC Dashboard & Forensics Upgrade Release Report](../docs/UPGRADE_RELEASE_REPORT.md)
