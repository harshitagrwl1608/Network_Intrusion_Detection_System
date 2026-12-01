# NetGuard IDS — Documentation Index

This directory contains the complete developer and operator documentation for NetGuard IDS.

---

## Documentation Map

| Document | Description |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | System architecture, module map, `AF_PACKET` hybrid capture, WAL persistence, packet/alert schemas |
| [INSTALLATION_AND_USAGE.md](INSTALLATION_AND_USAGE.md) | Installation, live capture, split `--sniffer-only` / `--dashboard-only` modes, PCAP replay, evaluation |
| [CONFIGURATION.md](CONFIGURATION.md) | All configuration variables, DNS allowlist settings, parallel profiles, and notification env overrides |
| [DETECTION_ENGINE.md](DETECTION_ENGINE.md) | All 23 detection rules — purpose, mechanism, thresholds, verified DNS allowlist, limitations |
| [DASHBOARD_AND_FORENSICS_GUIDE.md](DASHBOARD_AND_FORENSICS_GUIDE.md) | 10-workspace SOC Dashboard SPA, KQL hunting, Alert Calendar, flow forensics, and REST APIs |
| [PARALLEL_PERFORMANCE_GUIDE.md](PARALLEL_PERFORMANCE_GUIDE.md) | `AF_PACKET` hybrid live path, dynamic profile scaling, `ParallelReorderBuffer`, and speed benchmarks |
| [PCAP_ANALYSIS_AND_RETENTION.md](PCAP_ANALYSIS_AND_RETENTION.md) | Rotating libpcap retention ring-buffer, micro-PCAP slicing, and sandboxed offline replay |
| [NOTIFICATION_INTEGRATIONS.md](NOTIFICATION_INTEGRATIONS.md) | Multi-channel alert & report email dispatch (SMTP STARTTLS/SSL, Telegram, HMAC Webhook, SMS) |
| [TESTING_AND_DATA_SOURCES.md](TESTING_AND_DATA_SOURCES.md) | Test suite (1,084 local / 1,078 CI passed, 630 subtests), synthetic fixtures, and 22-PCAP corpus |
| [EVALUATION_RESULTS.md](EVALUATION_RESULTS.md) | Evaluation tiers, synthetic 42/42 results, ground-truth benchmark, DPI hardening, and speed numbers |
| [DEVELOPMENT_WORKFLOW.md](DEVELOPMENT_WORKFLOW.md) | Adding rules, LRU memory bounding, branch invariants (`antigravity/dashboard-forensics`), testing gates |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | Common errors, socket capabilities, threshold tuning, and operational security safeguards |
| [RELEASE_READINESS_REPORT.md](RELEASE_READINESS_REPORT.md) | Release candidate audit, architecture verification, and quality gates report |
| [UPGRADE_RELEASE_REPORT.md](UPGRADE_RELEASE_REPORT.md) | Comprehensive certification report of the SOC Dashboard, Forensics & Parallel Performance upgrade |
| [AI_ML_AUTONOMOUS_DEFENSE_ROADMAP.md](AI_ML_AUTONOMOUS_DEFENSE_ROADMAP.md) | **Future vision only** — long-term AI/ML evolution roadmap (not yet implemented) |

> [!NOTE]
> The `evaluation/` subdirectory contains in-depth evaluation methodology, ground-truth audit reports,
> and per-rule detection analysis accumulated over the project's development lifecycle.

---

## Quick Links

- **Run all tests**: `cd ids_project && python3 -m pytest tests/ -q`
- **Run synthetic evaluation**: `python3 ids_project/evaluation/run_eval.py`
- **Replay a PCAP**: `python3 -m ids_project.evaluation.replay --pcap file.pcap --db /tmp/out.db`
- **Start live IDS**: `sudo python3 ids_project/main.py`

