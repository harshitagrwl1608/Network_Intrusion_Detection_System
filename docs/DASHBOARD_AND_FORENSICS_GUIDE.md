# NetGuard IDS — SOC Dashboard & Network Traffic Forensics Architecture Guide

## 1. Executive Overview

NetGuard IDS features a professional-grade Security Operations Center (SOC) dashboard, forensic investigation suite, and network traffic analytics platform. Built on lightweight, zero-dependency foundational principles, the platform transforms NetGuard from a reactive alert feed into an integrated threat detection, forensic exploration, and incident management workspace.

```mermaid
flowchart TD
    subgraph Capture & Ingestion
        P1[Live Sniffer / AF_PACKET / Raw Sockets] --> FT[Bidirectional Flow Tracker]
        P2[PCAP Segments / Libpcap Ring Buffer] --> FT
        FT --> PE[Packet Event Cache & Hex Extraction]
        FT --> NF[(network_flows)]
        PE --> PX[(packet_events)]
    end

    subgraph Detection & Analytics
        FT --> RE[RuleEngine: 23 Protocol-Aware Rules]
        RE --> AL[(alerts)]
        FT --> BE[BaselineEngine: Rolling Median & MAD]
        BE --> AN[(traffic_anomalies)]
    end

    subgraph Incident Response & Outbox
        AL --> CM[Case Management Engine]
        CM --> CS[(cases, case_alerts, case_notes)]
        AL --> NO[Notification Outbox Manager]
        NO --> NT[(notification_outbox)]
        NO --> PR[SMTP / Telegram / Webhook / SMS]
    end

    subgraph SOC Dashboard Frontend
        API[REST APIs: Flask + SQLite/PostgreSQL]
        NF & AL & CS & AN & NT --> API
        API --> UI[Responsive 10-Workspace Single Page Application]
    end
```

---

## 2. Dedicated SOC Workspaces

The NetGuard frontend (`ids_project/dashboard/templates/index.html`) features a collapsible left-sidebar SPA across the SOC navigation views (Overview, Alerts, Alert Calendar, Traffic Monitor, Threat Hunting, PCAP Analysis, Cases & Incidents, Reports, Devices, Rules & Health, and Settings):

| # | Workspace Name | Primary Focus | Key Capabilities |
|---|----------------|---------------|------------------|
| 1 | **Overview (Dashboard)** | Executive Telemetry & Radar | 5 sparkline KPI cards (`1d`/`7d`/`30d`), Traffic & Threat Overview line/24h-rule chart, Top Attack Types donut, live SSE Recent Alerts, System Status host telemetry bars, and Plain-Language Summary. |
| 2 | **Traffic Monitor** | Deep Session Forensics | KQL + CIDR subnet queries (`src_ip : "192.168.1.0/24"`), Visual Query Builder, natural-language Query Assistant, server-side pagination, CSV export, and forensic JSON/PCAP session export. |
| 3 | **Alerts & Alert Calendar** | Alert Triage & Historical Heatmap | Dynamic rule dropdown (all 23 rules), live SSE stream, history ranges, monthly calendar heatmap with per-day alert drilldown, and investigation modal. |
| 4 | **Threat Hunting** | Proactive Hypothesis Search | 10 pre-configured hypotheses (`all_alerted_flows`, `dns_anomalies`, `stealth_scan`, `icmp_tunnel`, etc.) + KQL/CIDR/IP/domain/payload correlation across alerts, flows, packet events, and anomalies. |
| 5 | **PCAP Analysis** | Offline Packet Forensics | Drag-and-drop PCAP upload, isolated sandboxed replay, job progress polling, artifact download. |
| 6 | **Cases & Incidents** | Case Lifecycle & Collaboration | Multi-alert incident bundling, status progression, analyst notes, HTML case report export, audit history. |
| 7 | **Reports** | Governance & Compliance | 9 automated report types in HTML, JSON, and CSV format across custom time windows, plus **Generate & Email** (`To`/`Cc`/`Bcc`) via durable outbox. |
| 8 | **Network Devices** | Asset Inventory & ARP Integrity | LAN host discovery, IP-MAC binding history, IEEE 802 randomized MAC classification. |
| 9 | **Rules & Health** | Detection Governance | Analyst feedback loop (`true_positive`/`false_positive`), effective precision metrics, tuning recommendations. |
| 10 | **Settings & Telemetry** | Diagnostics, Feeds & Integrations | Hardware capability auto-tuning, SMTP/Telegram/Webhook/SMS configuration wizard, baseline quarantine toggle, Verified DNS Exception Feeds (CISA `.gov` + CIRCL MISP + local exceptions), and audit logs. |

---

## 3. Deep Traffic Forensics & Investigation Drawer

### Bidirectional Flow Tracking
`FlowTracker` (`ids_project/forensics/flow_tracker.py`) canonicalizes bidirectional network communications using lexicographical 5-tuple ordering:
$$\text{flow\_id} = \text{SHA256}(\min(\text{IP}_A, \text{IP}_B) \mathbin{\Vert} \min(\text{P}_A, \text{P}_B) \mathbin{\Vert} \max(\text{IP}_A, \text{IP}_B) \mathbin{\Vert} \max(\text{P}_A, \text{P}_B) \mathbin{\Vert} \text{PROTO})[:16]$$

- **Direction Classification**: Differentiates `inbound` vs. `outbound` traffic relative to RFC 1918 private subnets.
- **Packet Event Buffering**: Retains the initial $N$ packet headers and hex-encoded payloads per flow for forensic dissection.
- **Micro-PCAP Slicing**: Analysts can download a synthetic libpcap slice (`/api/traffic/<flow_id>/pcap`) containing only the packets comprising a suspect session, ready for Wireshark inspection.

### Flow Detail Inspection Drawer
Clicking any flow row in the Traffic Explorer slides open the forensic drawer:
- **5-Tuple Header**: Protocol, client/server addresses, ephemeral ports, session duration, and byte volume.
- **Associated Detections**: Embedded alert cards correlated to the flow via `flow_id`.
- **Packet Hex Dump**: Raw packet disassembly displaying byte offsets, hex bytes, and ASCII translations.

---

## 4. REST API Specifications

The dashboard backend (`ids_project/dashboard/app.py`) provides authenticated REST APIs:

### Rule Inventory
- `GET /api/rules`: Returns complete metadata inventory for all 23 detection rules, including version, category, default severity, confidence, and bound protocols.

### Overview Telemetry & Live Capture Metrics
- `GET /api/overview/telemetry?days=1|7|30`: Aggregated KPI counts, bucketed sparklines, traffic & threat timeline, and top attack types breakdown.
- `GET /api/metrics`: Live `PacketProcessingMetrics` snapshot (`counters`, `throughput`, `latency` percentiles, `capture_pipeline` backend/adaptive mode/drops).

### Traffic Explorer & Session Forensics
- `GET /api/traffic`: Search and filter network flows (`q` KQL/CIDR query, `src_ip`, `dst_ip`, `protocol`, `port`, `direction`, `alerted`, `sort_by`, `order`, `page`, `page_size`).
- `POST /api/traffic/assistant`: Deterministic natural-language to KQL query translation.
- `GET /api/traffic/<flow_id>`: Detailed flow session state, correlated alerts with parsed `evidence`, decoded TCP flags (`tcp_flags_decoded`), and packet hex dump.
- `GET /api/traffic/<flow_id>/forensics.json`: Download correlated forensic JSON bundle (flow, alerts, packet events).
- `GET /api/traffic/<flow_id>/pcap`: Stream synthesized binary `.pcap` capture of the specific flow.
- `GET /api/traffic/export`: Download current flow search results as CSV.

### Proactive Threat Hunting & Saved Searches
- `GET /api/hunting/search`: Correlated hypothesis search (`type=preset|rule|ip|cidr|port|domain|string|anomaly|kql`, `preset`, `q`, `hours`) returning unified results across `alerts`, `network_flows`, `packet_events`, and `traffic_anomalies`.
- `GET /api/saved-searches` / `GET /api/traffic/saved-searches`: List saved hunting queries.
- `POST /api/saved-searches` / `POST /api/traffic/saved-searches`: Persist a named hunting filter (`name`, `description`, `query_params_json`).
- `DELETE /api/saved-searches/<id>`: Remove a saved query.

### Offline PCAP Analysis
- `POST /api/pcap/upload`: Upload a capture file for sandboxed background replay.
- `GET /api/pcap/jobs`: List status of offline analysis jobs.
- `GET /api/pcap/jobs/<job_id>`: Job status, packet progress, and detection findings.
- `GET /api/pcap/jobs/<job_id>/export?format=json|csv`: Export offline replay findings.

### Statistical Baselines & Anomalies
- `GET /api/baselines`: Rolling Median, MAD, and EWMA metrics across all 6 tracked network signals.
- `GET /api/anomalies`: Recent statistical anomalies flagged by the baseline engine.
- `POST /api/baselines/quarantine`: Toggle baseline model quarantine (`{"quarantine": true|false}`) to freeze learning during incidents.

### Incident Cases
- `GET /api/cases`: Query active and historical incident cases with status and priority filters.
- `POST /api/cases`: Create a new case (`title`, `description`, `severity`, `assignee`, `alert_ids`).
- `GET /api/cases/<case_id>`: Detailed case record, linked alerts, analyst notes, and timeline.
- `PATCH /api/cases/<case_id>`: Update status (`new` $\to$ `open` $\to$ `investigating` $\to$ `resolved` $\to$ `false_positive`), priority, or assignee.
- `POST /api/cases/<case_id>/alerts`: Associate additional alert IDs with the case.
- `POST /api/cases/<case_id>/notes`: Append an analyst note to the case history.

### Multi-Format Reports
- `GET /api/reports/types`: List available report templates, formats (`html`, `json`, `csv`), and whether email is configured.
- `GET /api/reports/generate?type=<type>&hours=<hours>&format=html|json|csv`: Download dynamically generated compliance or executive reports.
- `POST /api/reports/email`: Generate a report and queue it for email delivery (`type`, `format`, `hours`, `to`, `cc`, `bcc`). Returns `202` with the queued job, attachment size and SHA-256.
- `GET /api/reports/outbox`: Recent report-delivery jobs with status, retry count, errors and outbox counters.

### Detection Health & Feedback
- `POST /api/feedback/reclassify`: Reclassify an alert (`true_positive` vs. `false_positive`) with an analyst rationale, updating rule metrics without double-counting.

### System Metrics, Concurrency & DNS Allowlist
- `GET /api/system/metrics`: Host CPU/RAM/disk utilization, live `capture_pps` / `peak_pps` / `avg_pps`, hardware capabilities, auto-tuned parallel profile, queue depths, and DB storage metrics.
- `GET /api/audit-log`: Query immutable administrative and analyst action logs.
- `GET /api/dns/allowlist`: Return status, entry counts, feed metadata, and custom exceptions for verified `DNS_FREQ` exception feeds (CISA `.gov` + CIRCL MISP).
- `POST /api/dns/allowlist/refresh`: Force-refresh CISA `.gov` and CIRCL MISP feeds and hot-reload active `DnsRule` instances.
- `POST /api/dns/allowlist/custom`: Add or remove a validated local exception domain and hot-reload `DnsRule`.
- **Non-Blocking Concurrency**: Flask request threads use per-thread SQLite WAL connections (`PRAGMA journal_mode=WAL`) and resolve public GeoIP / reverse DNS asynchronously via bounded `OrderedDict` LRU + negative caches (`pending` returned immediately on cache miss).

---

## 5. Persistent Schema Architecture

The forensics data layer (`ids_project/storage/forensics_db.py`) runs natively on both SQLite and PostgreSQL:

```sql
-- Network Session Flow Records
CREATE TABLE IF NOT EXISTS network_flows (
    flow_id         TEXT PRIMARY KEY,
    start_time      REAL NOT NULL,
    last_seen       REAL NOT NULL,
    src_ip          TEXT NOT NULL,
    src_port        INTEGER NOT NULL,
    dst_ip          TEXT NOT NULL,
    dst_port        INTEGER NOT NULL,
    protocol        TEXT NOT NULL,
    packet_count    INTEGER DEFAULT 0,
    byte_count      INTEGER DEFAULT 0,
    direction       TEXT DEFAULT 'unknown',
    alert_count     INTEGER DEFAULT 0
);

-- Packet Event Samples for Deep Inspection
CREATE TABLE IF NOT EXISTS packet_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id         TEXT NOT NULL,
    packet_index    INTEGER NOT NULL,
    timestamp       REAL NOT NULL,
    protocol        TEXT NOT NULL,
    src_ip          TEXT,
    src_port        INTEGER,
    dst_ip          TEXT,
    dst_port        INTEGER,
    packet_len      INTEGER,
    tcp_flags       TEXT,
    payload_preview TEXT,
    raw_hex         TEXT,
    FOREIGN KEY(flow_id) REFERENCES network_flows(flow_id)
);

-- Incident Management Cases
CREATE TABLE IF NOT EXISTS cases (
    case_id         TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    description     TEXT,
    severity        TEXT DEFAULT 'medium',
    status          TEXT DEFAULT 'open',
    priority        TEXT DEFAULT 'p2',
    assignee        TEXT,
    created_at      REAL NOT NULL,
    updated_at      REAL NOT NULL,
    closed_at       REAL
);
```

