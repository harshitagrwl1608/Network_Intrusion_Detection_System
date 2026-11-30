"""
main.py — IDS Entry Point
--------------------------
Starts three concurrent components:
  1. Analysis loop   (background thread, runs every ANALYSIS_INTERVAL seconds)
  2. Packet sniffer  (background thread, runs continuously)
  3. Flask dashboard (main thread, blocking)

Run with:
  sudo python main.py

Required privilege: root / CAP_NET_RAW for raw socket access.

Environment overrides (see config.py):
  IDS_INTERFACE=wlan0 sudo -E python main.py
"""

import sys
import os
import threading
import time
import logging

# ── Logging setup (before any imports that log) ──
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("ids.main")

# Allow relative imports from project root
sys.path.insert(0, os.path.dirname(__file__))

import config
from storage.db import get_connection, init_db, register_alert_persistence_hook
from engine.blocklist import load_blocklist
from engine.dns_allowlist import load_dns_allowlist
from engine.rules import RuleEngine, DnsRule
from capture.sniffer import start_sniff
from analysis.aggregator import run_analysis
from storage.db import prune_old_alerts
from dashboard.app import app as flask_app, _baseline_engine
from forensics.flow_tracker import FlowTracker
from notifications.outbox import get_outbox_manager, on_alert_persisted
from analytics.baselines import BaselineCollector


# ---------------------------------------------------------------------------
# Background threads
# ---------------------------------------------------------------------------

def analysis_loop(conn, flow_tracker=None):
    """Periodically run the analysis/plain-language layer.
    Also flushes idle network flows to DB and runs daily alert pruning.
    """
    logger.info(f"Analysis loop started (interval: {config.ANALYSIS_INTERVAL}s)")
    _prune_interval = 86400          # run pruning once per day
    _last_prune     = time.time()
    _flow_flush_interval = 30.0      # flush idle flows to DB every 30 s
    _last_flow_flush = time.time()
    while True:
        try:
            result = run_analysis(conn)
            logger.info(
                f"Analysis: threat={result['threat_level']}  "
                f"alerts={result['alert_count']}  "
                f"observations={len(result['observations'])}"
            )
        except Exception as e:
            logger.error(f"Analysis error: {e}")

        now = time.time()

        # Flush idle flows to DB so Traffic Explorer always has fresh data
        if flow_tracker is not None and (now - _last_flow_flush) >= _flow_flush_interval:
            try:
                flow_tracker.prune_stale(now)
                flow_tracker.flush()
            except Exception as e:
                logger.debug(f"Flow flush error: {e}")
            _last_flow_flush = now

        # Daily pruning — enforce retention window
        if config.ALERT_RETENTION_DAYS > 0 and (now - _last_prune) >= _prune_interval:
            try:
                deleted = prune_old_alerts(conn, config.ALERT_RETENTION_DAYS)
                if deleted:
                    logger.info(f"Pruned {deleted} rows older than {config.ALERT_RETENTION_DAYS} days")
            except Exception as e:
                logger.error(f"Pruning error: {e}")
            _last_prune = now

        time.sleep(config.ANALYSIS_INTERVAL)


def sniffer_thread(interface: str, engine: RuleEngine, flow_tracker=None):
    """Capture packets in a background thread."""
    try:
        start_sniff(interface, engine, flow_tracker=flow_tracker)
    except PermissionError:
        logger.critical(
            "Permission denied — packet capture requires root.\n"
            "Run: sudo python main.py\n"
            "Or set capability: sudo setcap cap_net_raw+eip $(which python3)\n"
            "Continuing without sniffer..."
        )
    except Exception as e:
        logger.critical(f"Sniffer crashed: {e}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description="NetGuard IDS Entry Point")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dashboard-only",
        action="store_true",
        help="Run only the Flask dashboard server (reads/writes SQLite WAL DB written by a separate sniffer process).",
    )
    mode_group.add_argument(
        "--sniffer-only",
        action="store_true",
        help="Run only packet capture, detection engine, and background analysis without starting the HTTP server.",
    )
    args = parser.parse_args(argv)

    logger.info("=" * 50)
    logger.info("  NetGuard IDS Starting")
    logger.info(f"  Interface : {config.INTERFACE}")
    logger.info(f"  DB backend: {config.DB_BACKEND}")
    if not args.sniffer_only:
        logger.info(f"  Dashboard : http://{config.DASHBOARD_HOST}:{config.DASHBOARD_PORT}")
    logger.info("=" * 50)

    # ── 1. Database ──
    conn = get_connection()
    init_db(conn)
    logger.info("Database ready")

    def _worker_conn():
        return get_connection() if config.DB_BACKEND == "sqlite" else conn

    if not args.dashboard_only:
        # ── 2. Blocklist ──
        blocklist = load_blocklist(config.BLOCKLIST_PATH, config.BLOCKLIST_URL)

        # ── 3. Rule engine & Flow Tracker (dedicated SQLite connections per worker) ──
        flow_tracker = FlowTracker(db_conn=_worker_conn())
        engine = RuleEngine(_worker_conn(), blocklist, config)
        engine.set_flow_tracker(flow_tracker)
        logger.info(f"Rule engine ready ({len(engine.rules)} rules) with forensic FlowTracker")

        # Non-blocking background refresh of authoritative CISA .gov + CIRCL MISP DNS allowlists
        def _refresh_dns_allowlist_bg():
            try:
                updated = load_dns_allowlist(
                    custom_path=getattr(config, "DNS_ALLOWLIST_PATH", "data/dns_allowlist.txt"),
                    cache_path=getattr(config, "DNS_ALLOWLIST_CACHE_PATH", "data/dns_allowlist_cache.json"),
                    trusted_hosts=getattr(config, "TRUSTED_HOSTS", set()),
                    trusted_domains_cfg=getattr(config, "TRUSTED_DOMAINS", ()),
                    download_if_stale=True,
                    max_age_hours=getattr(config, "DNS_ALLOWLIST_MAX_AGE_HOURS", 24),
                )
                for r in engine.rules:
                    if isinstance(r, DnsRule):
                        r.set_trusted_freq_domains(updated)
                logger.info(f"DNS allowlist background sync complete ({len(updated)} verified domains)")
            except Exception as exc:
                logger.debug(f"DNS allowlist background sync skipped/failed: {exc}")

        threading.Thread(target=_refresh_dns_allowlist_bg, name="dns-allowlist-sync", daemon=True).start()

        # ── 4. Notifications Outbox ──
        outbox_mgr = get_outbox_manager(conn=_worker_conn(), min_severity="medium")
        register_alert_persistence_hook(on_alert_persisted)
        outbox_mgr.start_worker(interval_s=2.0)
        logger.info("Notification outbox worker started")

        # ── 5. Analytics & Baseline Telemetry Collector ──
        from capture.metrics import get_active_metrics
        baseline_collector = BaselineCollector(
            _baseline_engine,
            flow_tracker=flow_tracker,
            metrics_tracker=get_active_metrics(),
            conn=_worker_conn(),
            interval_s=5.0,
        )
        baseline_collector.start()
        logger.info("Statistical baseline collector started")

        # ── 6. Analysis loop thread ──
        t_analysis = threading.Thread(
            target=analysis_loop,
            args=(_worker_conn(), flow_tracker),
            name="analysis-loop",
            daemon=True,
        )
        t_analysis.start()

        # ── 7. Sniffer thread ──
        t_sniffer = threading.Thread(
            target=sniffer_thread,
            args=(config.INTERFACE, engine, flow_tracker),
            name="packet-sniffer",
            daemon=True,
        )
        t_sniffer.start()
        logger.info(f"Packet sniffer started on '{config.INTERFACE}'")

        if args.sniffer_only:
            logger.info("Running in --sniffer-only mode (Ctrl+C to stop)")
            try:
                while t_sniffer.is_alive():
                    time.sleep(1.0)
            except KeyboardInterrupt:
                logger.info("Shutting down sniffer...")
                engine.flush()
                flow_tracker.stop()
                outbox_mgr.stop_worker()
                baseline_collector.stop()
            return

    # ── 8. Flask dashboard (blocking — main thread) ──
    logger.info(f"Starting dashboard at http://localhost:{config.DASHBOARD_PORT}")
    flask_app.run(
        host=config.DASHBOARD_HOST,
        port=config.DASHBOARD_PORT,
        debug=config.DASHBOARD_DEBUG,
        use_reloader=False,  # reloader would fork and break threads
        threaded=True,
    )


if __name__ == "__main__":
    main()
