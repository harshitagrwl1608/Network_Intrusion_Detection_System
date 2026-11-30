# =============================================================================
# IDS Configuration
# All tuneable parameters live here. Adjust thresholds after Suricata evaluation.
# =============================================================================

import os
import math
import logging

logger = logging.getLogger(__name__)


def _detection_int(name: str, default: int) -> int:
    """Read an integer detection setting without aborting module startup."""
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except (TypeError, ValueError, OverflowError):
        logger.warning("Invalid %s value; using default %s", name, default)
        return default


def _detection_float(name: str, default: float) -> float:
    """Read a finite floating-point detection setting without startup failure."""
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError, OverflowError):
        logger.warning("Invalid %s value; using default %s", name, default)
        return default
    if not math.isfinite(value):
        logger.warning("Invalid non-finite %s value; using default %s", name, default)
        return default
    return value

# Load .env file if present (requires python-dotenv, listed in requirements.txt)
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
except ImportError:
    pass  # python-dotenv not installed — fall back to plain os.getenv()

# --- Network ---
INTERFACE = os.getenv("IDS_INTERFACE", "eth0")  # override with: export IDS_INTERFACE=wlan0

# --- Storage ---
# SQLite (default) — set DB_BACKEND="postgres" and provide POSTGRES_URL to switch
DB_BACKEND = os.getenv("DB_BACKEND", "sqlite")          # "sqlite" | "postgres"
SQLITE_PATH = os.getenv("SQLITE_PATH", "storage/alerts.db")
POSTGRES_URL = os.getenv("POSTGRES_URL", "")            # e.g. postgresql://user:pass@host/dbname

# --- Blocklist ---
BLOCKLIST_PATH = os.getenv("BLOCKLIST_PATH", "data/blocklist.txt")
BLOCKLIST_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"

# --- Verified DNS Allowlist Feeds (Government .gov + CIRCL MISP + local hosts) ---
DNS_ALLOWLIST_PATH = os.getenv("DNS_ALLOWLIST_PATH", "data/dns_allowlist.txt")
DNS_ALLOWLIST_CACHE_PATH = os.getenv("DNS_ALLOWLIST_CACHE_PATH", "data/dns_allowlist_cache.json")
DNS_ALLOWLIST_MAX_AGE_HOURS = _detection_int("DNS_ALLOWLIST_MAX_AGE_HOURS", 24)
TRUSTED_DOMAINS: tuple[str, ...] = tuple(
    d.strip().lower() for d in os.getenv("IDS_TRUSTED_DOMAINS", "").split(",") if d.strip()
)

# --- ARP table (persistent IP→MAC mapping) ---
ARP_TABLE_PATH = "data/arp_table.json"

# --- Detection Thresholds ---
# After each change, replay a known-benign PCAP and verify FP rate stays low.
# Then replay a known-attack PCAP and verify TPs still fire.
PORT_SCAN_THRESHOLD = _detection_int("PORT_SCAN_THRESHOLD", 15)   # distinct ports OR hosts in window
TCP_STEALTH_SCAN_THRESHOLD = _detection_int("TCP_STEALTH_SCAN_THRESHOLD", 15)  # FIN/NULL/Xmas destination ports
UDP_SCAN_THRESHOLD = _detection_int("UDP_SCAN_THRESHOLD", 15)     # distinct UDP ports OR hosts in window
UDP_FLOOD_THRESHOLD = _detection_int("UDP_FLOOD_THRESHOLD", 50)   # UDP packets to single target
UDP_FLOOD_WINDOW = _detection_int("UDP_FLOOD_WINDOW", 5)         # seconds in flood window
UDP_FLOOD_WEB_THRESHOLD = _detection_int("UDP_FLOOD_WEB_THRESHOLD", 500)  # QUIC/UDP 443 burst threshold
SYN_FLOOD_THRESHOLD = _detection_int("SYN_FLOOD_THRESHOLD", 100)  # SYN packets in window
RST_FLOOD_THRESHOLD = _detection_int("RST_FLOOD_THRESHOLD", 100)  # RST packets in window
RST_RESPONSE_GRACE_SECONDS = _detection_float("RST_RESPONSE_GRACE_SECONDS", 5.0)  # Match SYN → closed-port RST
DISTRIBUTED_SYN_FLOOD_THRESHOLD = _detection_int("DISTRIBUTED_SYN_FLOOD_THRESHOLD", 500)
DISTRIBUTED_SYN_FLOOD_MIN_SOURCES = _detection_int("DISTRIBUTED_SYN_FLOOD_MIN_SOURCES", 20)
TIME_WINDOW = _detection_int("TIME_WINDOW", 10)                    # seconds
ICMP_SWEEP_THRESHOLD = _detection_int("ICMP_SWEEP_THRESHOLD", 12)  # distinct echo targets in window
ICMP_FLOOD_THRESHOLD = _detection_int("ICMP_FLOOD_THRESHOLD", 50)  # echo requests to single target
ICMP_FLOOD_WINDOW    = _detection_int("ICMP_FLOOD_WINDOW", 5)      # seconds in flood window

# --- Trusted Hosts (exempt from scan, SYN-flood, and ICMP sweep rules) ---
# Add your gateway, local DNS server, CDN ranges, or CIDR blocks.
# Accepts: individual IPs, hostnames (as they appear in tcpdump), CIDR ranges.
# Configurable via GATEWAY_IP and IDS_TRUSTED in .env
TRUSTED_HOSTS: set = set()

_gateway = os.getenv("GATEWAY_IP", "192.168.1.1").strip()
if _gateway:
    TRUSTED_HOSTS.add(_gateway)

# Extra trusted hosts from env: IDS_TRUSTED=1.2.3.4,5.6.7.8,router.local
_extra_trusted = os.getenv("IDS_TRUSTED", "")
if _extra_trusted:
    TRUSTED_HOSTS.update(h.strip() for h in _extra_trusted.split(",") if h.strip())

# --- Feedback ---
# File where analyst feedback (TP/FP classifications) is stored as JSONL
FEEDBACK_PATH = os.getenv("FEEDBACK_PATH", "data/feedback.jsonl")

# --- Deep Packet Inspection (bounded packet and TCP stream inspection) ---
PAYLOAD_INSPECTION  = os.getenv("PAYLOAD_INSPECTION", "true").lower() == "true"
PAYLOAD_MAX_BYTES   = _detection_int("PAYLOAD_MAX_BYTES", 512)   # per-packet and per-flow TCP buffer cap

# --- DNS / DGA Detection (DnsRule) ---
# entropy_threshold: raise if too many FPs on random-looking but legit names.
# DGA-like labels often reach 3.8; short human-readable labels are ~2.5–3.2.
DNS_ENTROPY_THRESHOLD = _detection_float("DNS_ENTROPY_THRESHOLD", 3.8)  # bits/char
DNS_QUERY_MAX_LEN     = _detection_int("DNS_QUERY_MAX_LEN", 60)         # longest DNS label in chars
# Query-frequency detection: alert if src queries same parent domain >= N times in T seconds.
DNS_FREQ_THRESHOLD    = _detection_int("DNS_FREQ_THRESHOLD", 20)         # queries in window
DNS_FREQ_WINDOW       = _detection_int("DNS_FREQ_WINDOW", 60)            # seconds
# Subdomain exfiltration: alert if src uses >= N distinct subdomains under same parent in window.
# Attackers encode data in subdomains (e.g. aGVsbG8=.evil.com). Set 0 to disable.
DNS_SUBDOMAIN_THRESHOLD = _detection_int("DNS_SUBDOMAIN_THRESHOLD", 20)  # distinct subdomains
DNS_SUBDOMAIN_WINDOW    = _detection_int("DNS_SUBDOMAIN_WINDOW", 60)     # seconds

# --- TLS Inspection (TlsAnomalyRule) ---
TLS_INSPECTION = os.getenv("TLS_INSPECTION", "true").lower() in ("true", "1")
TLS_COOLDOWN_S = _detection_float("TLS_COOLDOWN_S", 60.0)
CLEAR_HTTP_TLS_COOLDOWN_S = _detection_float("CLEAR_HTTP_TLS_COOLDOWN_S", 600.0)
CLEAR_HTTP_TLS_WINDOW_S = _detection_float("CLEAR_HTTP_TLS_WINDOW_S", 600.0)
CLEAR_HTTP_TLS_MIN_REQUESTS = _detection_int("CLEAR_HTTP_TLS_MIN_REQUESTS", 2)

# --- IP Fragmentation Anomaly (IpFragmentAnomalyRule) ---
IP_FRAGMENT_ANOMALY_COOLDOWN_S = _detection_float("IP_FRAGMENT_ANOMALY_COOLDOWN_S", 60.0)
IP_FRAGMENT_REASSEMBLY_TIMEOUT_S = _detection_float("IP_FRAGMENT_REASSEMBLY_TIMEOUT_S", 30.0)

# --- Analysis ---
ANALYSIS_INTERVAL = int(os.getenv("ANALYSIS_INTERVAL", 30))       # seconds between runs

# --- Dashboard ---
# Default to 127.0.0.1 so unauthenticated interface is not exposed to the local network
DASHBOARD_HOST = os.getenv("DASHBOARD_HOST", "127.0.0.1")
DASHBOARD_PORT = int(os.getenv("DASHBOARD_PORT", 5000))
DASHBOARD_DEBUG = os.getenv("DASHBOARD_DEBUG", "false").lower() == "true"
DASHBOARD_AUTH_ENABLED = os.getenv("DASHBOARD_AUTH_ENABLED", "false").lower() == "true"
DASHBOARD_USERNAME = os.getenv("DASHBOARD_USERNAME", "admin")
DASHBOARD_PASSWORD = os.getenv("DASHBOARD_PASSWORD", None)
DASHBOARD_CSRF_ENABLED = os.getenv("DASHBOARD_CSRF_ENABLED", "true").lower() == "true"
SECRET_KEY = os.getenv("NETGUARD_SECRET_KEY", os.getenv("SECRET_KEY", None))

# --- History & Retention ---
# How many days of alerts to keep in the database (older rows are pruned).
# Set to 0 to disable auto-pruning (keep forever).
ALERT_RETENTION_DAYS = int(os.getenv("ALERT_RETENTION_DAYS", 7))

# Default time window shown by the dashboard history view (days).
HISTORY_DAYS = int(os.getenv("HISTORY_DAYS", 7))

# --- Brute Force Detection (BruteForceRule) ---
# Fires when a source makes >= N SYN attempts to the same auth port in the window.
# Auth ports: SSH(22), RDP(3389), SMB(445), MySQL(3306), VNC(5900), etc.
# Raise threshold or increase window to reduce FPs on legitimate retry-heavy services.
BRUTE_FORCE_THRESHOLD = _detection_int("BRUTE_FORCE_THRESHOLD", 20)  # SYN attempts in window
BRUTE_FORCE_WINDOW    = _detection_int("BRUTE_FORCE_WINDOW", 60)     # seconds
# Optional nonstandard auth/admin ports. Avoid generic web ports by default;
# add deployment-specific admin endpoints explicitly, e.g. 8443,9443.
BRUTE_FORCE_EXTRA_PORTS = tuple(
    int(port.strip()) for port in os.getenv("BRUTE_FORCE_EXTRA_PORTS", "").split(",")
    if port.strip().isdigit() and 1 <= int(port.strip()) <= 65535
)

# --- Slow (Low-and-Slow) Port Scan Detection (SlowPortScanRule) ---
# Catches scanners that evade the 10s PortScanRule by spreading probes over a longer window.
# Higher threshold than PortScanRule because the long window accumulates more incidental traffic.
SLOW_SCAN_THRESHOLD = _detection_int("SLOW_SCAN_THRESHOLD", 30)  # distinct ports/hosts in window
SLOW_SCAN_WINDOW    = _detection_int("SLOW_SCAN_WINDOW", 120)    # seconds (default: 2 minutes)
SLOW_SCAN_COOLDOWN_S = _detection_float("SLOW_SCAN_COOLDOWN_S", 120.0)

# --- Outbound Data Exfiltration Detection (DataExfiltrationRule) ---
# Detects high-volume outbound data transfers or raw database/archive dumps to external IPs.
DATA_EXFIL_BYTE_THRESHOLD = _detection_int("DATA_EXFIL_BYTE_THRESHOLD", 50000)  # bytes in window
DATA_EXFIL_WINDOW         = _detection_int("DATA_EXFIL_WINDOW", 30)              # seconds in window
DATA_EXFIL_WEB_BYTE_THRESHOLD = _detection_int("DATA_EXFIL_WEB_BYTE_THRESHOLD", 1000000)

# --- TCP Zero-Window / Sockstress DoS Detection (TcpZeroWindowRule) ---
# Detects persistent zero-window advertisements aimed at exhausting socket buffers / memory.
TCP_ZERO_WINDOW_THRESHOLD = _detection_int("TCP_ZERO_WINDOW_THRESHOLD", 20)  # zero-window pkts in window
TCP_ZERO_WINDOW_WINDOW    = _detection_int("TCP_ZERO_WINDOW_WINDOW", 10)     # seconds
TCP_ZERO_WINDOW_COOLDOWN  = _detection_float("TCP_ZERO_WINDOW_COOLDOWN", 60.0)  # per-pair cooldown seconds
TCP_ZERO_WINDOW_MIN_FLOWS = _detection_int("TCP_ZERO_WINDOW_MIN_FLOWS", 3)  # multi-flow corroboration
PAYLOAD_ALERT_COOLDOWN_S = _detection_float("PAYLOAD_ALERT_COOLDOWN_S", 60.0)

# --- Non-DNS Traffic on Port 53 (NonDnsTrafficOnDnsPortRule) ---
NON_DNS_ON_DNS_PORT_COOLDOWN_S = _detection_float("NON_DNS_ON_DNS_PORT_COOLDOWN_S", 60.0)

# --- ICMP Covert Tunnel & Shell Detection (IcmpTunnelRule) ---
ICMP_TUNNEL_ENTROPY_THRESHOLD  = _detection_float("ICMP_TUNNEL_ENTROPY_THRESHOLD", 4.5)
ICMP_TUNNEL_MIN_BYTES          = _detection_int("ICMP_TUNNEL_MIN_BYTES", 64)
ICMP_TUNNEL_COOLDOWN_S         = _detection_float("ICMP_TUNNEL_COOLDOWN_S", 60.0)

# --- IRC-Based Botnet C2 Beaconing Detection (IrcC2BeaconingRule) ---
# Detects repeated TCP connections to IRC ports (6667, 6697, 194, 6660-6669)
# and IRC protocol verb signatures (PING/PONG/NICK/USER/JOIN/PRIVMSG).
IRC_BEACONING_THRESHOLD    = _detection_int("IRC_BEACONING_THRESHOLD", 5)    # SYN count in window
IRC_BEACONING_WINDOW       = _detection_int("IRC_BEACONING_WINDOW", 300)      # seconds (5 min)
IRC_BEACONING_COOLDOWN_S   = _detection_float("IRC_BEACONING_COOLDOWN_S", 300.0)  # per-pair cooldown
IRC_BEACONING_MAX_SOURCES  = _detection_int("IRC_BEACONING_MAX_SOURCES", 2048)    # LRU state cap

