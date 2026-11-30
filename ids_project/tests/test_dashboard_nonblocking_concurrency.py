"""Regression tests for dashboard non-blocking GeoIP/rDNS, WAL concurrency, and thread safety."""

import os
import sys
import time
import threading
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config


@pytest.fixture()
def isolated_dashboard(tmp_path):
    """Provide an isolated SQLite DB and reset dashboard global state."""
    orig_sqlite = config.SQLITE_PATH
    orig_backend = config.DB_BACKEND
    db_file = str(tmp_path / "test_concurrency.db")
    config.DB_BACKEND = "sqlite"
    config.SQLITE_PATH = db_file

    import dashboard.app as d_app
    d_app._db_conn = None
    with d_app._GEO_LOCK:
        d_app._GEO_CACHE.clear()
        d_app._GEO_NEG_CACHE.clear()
        d_app._GEO_PENDING.clear()

    yield d_app, db_file

    if d_app._db_conn is not None:
        try:
            d_app._db_conn.close()
        except Exception:
            pass
        d_app._db_conn = None
    config.SQLITE_PATH = orig_sqlite
    config.DB_BACKEND = orig_backend


def test_api_status_does_not_leak_rule_engine_threads(isolated_dashboard):
    """Repeated /api/status calls must not spawn RuleEngine background threads."""
    d_app, _ = isolated_dashboard
    client = d_app.app.test_client()

    # Warm up once
    resp = client.get("/api/status")
    assert resp.status_code == 200
    baseline_threads = threading.active_count()

    for _ in range(10):
        r = client.get("/api/status")
        assert r.status_code == 200
        assert r.get_json()["active_rules_count"] >= 1

    assert threading.active_count() <= baseline_threads + 1


def test_per_thread_sqlite_connections_and_wal_mode(isolated_dashboard):
    """Each worker thread receives its own SQLite connection in WAL mode."""
    d_app, _ = isolated_dashboard
    main_conn = d_app.get_db()
    mode_row = main_conn.execute("PRAGMA journal_mode").fetchone()
    assert mode_row is not None and str(mode_row[0]).lower() == "wal"

    thread_conns = []

    def _worker():
        thread_conns.append(d_app.get_db())

    t1 = threading.Thread(target=_worker)
    t2 = threading.Thread(target=_worker)
    t1.start()
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)

    assert len(thread_conns) == 2
    assert thread_conns[0] is not main_conn
    assert thread_conns[1] is not main_conn
    assert thread_conns[0] is not thread_conns[1]


def test_by_date_nonblocking_on_slow_geoip(isolated_dashboard):
    """/api/alerts/by-date must return immediately without blocking on external GeoIP HTTP calls."""
    d_app, _ = isolated_dashboard
    from storage.db import write_alert

    conn = d_app.get_db()
    now = time.time()
    date_str = time.strftime("%Y-%m-%d", time.localtime(now))
    write_alert(conn, {
        "timestamp": now,
        "rule_name": "DNS_ANOMALY",
        "src_ip": "2001:4860:4828:7800::1",
        "dst_ip": "10.0.0.1",
        "dst_port": 53,
        "protocol": "UDP",
        "severity": "medium",
        "detail": "Public IPv6 alert",
    })

    def _slow_urlopen(*args, **kwargs):
        time.sleep(2.0)
        raise TimeoutError("simulated external timeout")

    client = d_app.app.test_client()
    with patch("urllib.request.urlopen", side_effect=_slow_urlopen):
        t0 = time.time()
        resp = client.get(f"/api/alerts/by-date?date={date_str}")
        elapsed = time.time() - t0

    assert resp.status_code == 200
    data = resp.get_json()
    assert data["total"] == 1
    assert elapsed < 0.5


def test_geo_lookup_negative_caches_failures(isolated_dashboard):
    """Failed _geo_lookup calls must be negative-cached to avoid repeated stalls."""
    d_app, _ = isolated_dashboard
    calls = 0

    def _failing_urlopen(*args, **kwargs):
        nonlocal calls
        calls += 1
        raise TimeoutError("timed out")

    with patch("urllib.request.urlopen", side_effect=_failing_urlopen):
        assert d_app._geo_lookup("198.51.100.42") is None
        assert d_app._geo_lookup("198.51.100.42") is None

    assert calls == 1


def test_alert_detail_returns_nonblocking_rdns_status(isolated_dashboard):
    """/api/alerts/<id> returns immediately with non-blocking rDNS status fields."""
    d_app, _ = isolated_dashboard
    from storage.db import write_alert

    conn = d_app.get_db()
    alert_id = write_alert(conn, {
        "timestamp": time.time(),
        "rule_name": "PORT_SCAN",
        "src_ip": "198.51.100.77",
        "dst_ip": "10.0.0.5",
        "dst_port": 22,
        "protocol": "TCP",
        "severity": "high",
        "detail": "Scan test",
    })

    client = d_app.app.test_client()
    t0 = time.time()
    resp = client.get(f"/api/alerts/{alert_id}")
    elapsed = time.time() - t0

    assert resp.status_code == 200
    data = resp.get_json()
    assert elapsed < 0.5
    assert "src_rdns" in data and data["src_rdns"]["status"] in ("resolved", "pending", "unavailable")
    assert "dst_rdns" in data and data["dst_rdns"]["status"] in ("resolved", "pending", "unavailable")


def test_geo_cache_lru_eviction_and_db_warming(isolated_dashboard):
    """_GEO_CACHE must respect LRU max bound and warm from persisted DB rows."""
    d_app, _ = isolated_dashboard
    from storage.db import write_alert

    conn = d_app.get_db()
    write_alert(conn, {
        "timestamp": time.time(),
        "rule_name": "BLOCKLIST",
        "src_ip": "198.51.100.88",
        "dst_ip": "10.0.0.1",
        "dst_port": 443,
        "protocol": "TCP",
        "severity": "high",
        "detail": "Persisted geo alert",
        "country": "Testland",
        "country_code": "TL",
        "city": "Testville",
    })

    # Simulate restart by clearing memory cache and resetting _db_conn
    with d_app._GEO_LOCK:
        d_app._GEO_CACHE.clear()
    d_app._db_conn = None

    # Re-initializing DB warms _GEO_CACHE from alerts table
    d_app.get_db()
    with d_app._GEO_LOCK:
        assert "198.51.100.88" in d_app._GEO_CACHE
        assert d_app._GEO_CACHE["198.51.100.88"]["country"] == "Testland"

        # Verify LRU bounding helper
        orig_max = d_app._GEO_MAX_CACHE_SIZE
        d_app._GEO_MAX_CACHE_SIZE = 5
        try:
            d_app._GEO_CACHE.clear()
            for i in range(10):
                d_app._cache_geo_put(f"203.0.113.{i}", {"country": "X", "country_code": "XX", "city": ""})
            assert len(d_app._GEO_CACHE) == 5
            assert "203.0.113.0" not in d_app._GEO_CACHE
            assert "203.0.113.9" in d_app._GEO_CACHE
        finally:
            d_app._GEO_MAX_CACHE_SIZE = orig_max


def test_reverse_dns_cache_lru_eviction():
    """ReverseDNSResolver._cache must evict oldest entries when exceeding max_cache_size."""
    from analytics.reverse_dns import ReverseDNSResolver

    resolver = ReverseDNSResolver(max_workers=2, max_cache_size=64)
    try:
        with patch("socket.gethostbyaddr", side_effect=lambda ip: (f"host-{ip}", [], [ip])):
            for i in range(80):
                resolver.resolve(f"198.51.100.{i}")
        with resolver._lock:
            assert len(resolver._cache) == 64
            assert "198.51.100.0" not in resolver._cache
            assert "198.51.100.79" in resolver._cache
    finally:
        resolver.shutdown(wait=True)


def test_flow_tracker_deferred_raw_hex_materialization(isolated_dashboard):
    """FlowTracker accepts raw_bytes without eager hex() and materializes raw_hex on correlate_alert."""
    d_app, _ = isolated_dashboard
    from forensics.flow_tracker import FlowTracker

    conn = d_app.get_db()
    tracker = FlowTracker(db_conn=conn)
    try:
        raw_payload = b"\x45\x00\x00\x28\xde\xad\xbe\xef"
        rec = {
            "type": "IP",
            "src_ip": "192.0.2.10",
            "dst_ip": "10.0.0.5",
            "src_port": 54321,
            "dst_port": 80,
            "protocol": "TCP",
            "ip_len": len(raw_payload),
            "event_timestamp": time.time(),
            "raw_bytes": raw_payload,
        }
        evt_id, flow_id = tracker.process_packet(rec)
        assert "raw_hex" not in rec  # hex encoding deferred on hot path

        tracker.correlate_alert({"rule_name": "PAYLOAD_HIT", "flow_id": flow_id, "event_id": evt_id}, rec, alert_id=1)
        tracker.flush()

        row = conn.execute(
            "SELECT raw_hex FROM packet_events WHERE event_id = ?", (evt_id,)
        ).fetchone()
        assert row is not None
        assert row[0] == raw_payload.hex()
    finally:
        tracker.stop()


def test_overview_telemetry_and_system_host_metrics(isolated_dashboard):
    """Verify /api/overview/telemetry and /api/system/metrics host_telemetry return real aggregates."""
    d_app, _ = isolated_dashboard
    from storage.db import write_alert
    from storage.forensics_db import upsert_network_flow

    conn = d_app.get_db()
    now = time.time()
    write_alert(conn, {
        "timestamp": now - 60,
        "rule_name": "PORT_SCAN",
        "src_ip": "192.168.1.50",
        "dst_ip": "10.0.0.10",
        "dst_port": 22,
        "protocol": "TCP",
        "severity": "high",
        "detail": "Vertical scan",
    })
    upsert_network_flow(conn, {
        "flow_id": "flow-overview-1",
        "start_time": now - 120,
        "last_seen": now - 30,
        "src_ip": "192.168.1.50",
        "dst_ip": "10.0.0.10",
        "src_port": 44444,
        "dst_port": 22,
        "protocol": "TCP",
        "packet_count": 42,
        "byte_count": 4096,
    })

    client = d_app.app.test_client()
    r = client.get("/api/overview/telemetry?days=7")
    assert r.status_code == 200
    data = r.get_json()
    assert data["total_alerts"] >= 1
    assert data["high_alerts"] >= 1
    assert data["total_bytes"] >= 4096
    assert data["active_flows"] >= 1
    assert len(data["sparklines"]["alerts"]) == 14
    assert len(data["top_attack_types"]) >= 1

    sm = client.get("/api/system/metrics")
    assert sm.status_code == 200
    sm_data = sm.get_json()
    assert "host_telemetry" in sm_data
    ht = sm_data["host_telemetry"]
    assert 0.0 <= ht["cpu_percent"] <= 100.0
    assert 0.0 <= ht["memory_percent"] <= 100.0
    assert 0.0 <= ht["disk_percent"] <= 100.0
    assert ht["cpu_cores"] >= 1
    assert ht["mem_total_gb"] > 0
    assert ht["disk_total_gb"] > 0
    assert ht["db_total_packets"] >= 42
    assert "capture_pps" in ht and ht["capture_pps"] >= 0.0
    assert "peak_pps" in ht and "avg_pps" in ht and "capture_kbps" in ht
    assert "name" in sm_data["performance_profile"]
    assert "load_1m" in sm_data["capabilities"]

    # Verify PacketProcessingMetrics live throughput feeds capture_pps cleanly
    from capture.metrics import PacketProcessingMetrics, get_active_metrics, set_active_metrics
    prev_metrics = get_active_metrics()
    live_m = PacketProcessingMetrics(latency_ring_size=64)
    try:
        set_active_metrics(live_m)
        for _ in range(50):
            live_m.record_callback()
            live_m.record_extraction_success()
            live_m.record_engine_submission()
            live_m.record_check_completed(0.0002)
        live_m.tick(now=live_m._last_tick_time + 1.0)
        sm2 = client.get("/api/system/metrics").get_json()["host_telemetry"]
        assert sm2["capture_pps"] >= 40.0
        assert sm2["peak_pps"] >= sm2["capture_pps"]
        assert sm2["total_packets_captured"] == 50
    finally:
        set_active_metrics(prev_metrics)


def test_hunting_correlation_and_flow_forensic_drawer_bundle(isolated_dashboard):
    """Verify Threat Hunting returns alert_id/flow_id/evidence and Flow Detail includes hex dump & forensic export."""
    d_app, _ = isolated_dashboard
    import json as _json
    from storage.db import write_alert
    from storage.forensics_db import upsert_network_flow, write_packet_event

    conn = d_app.get_db()
    now = time.time()
    flow_id = "flow-forensic-1"
    alert_id = write_alert(conn, {
        "timestamp": now - 10,
        "rule_name": "PAYLOAD_HIT",
        "rule_version": "1.24",
        "src_ip": "192.168.1.99",
        "dst_ip": "10.0.0.20",
        "src_port": 55555,
        "dst_port": 80,
        "protocol": "TCP",
        "severity": "high",
        "confidence": "HIGH",
        "detail": "SQL injection matched",
        "evidence_json": _json.dumps({"signature": "SQL_INJECTION", "matched": "UNION SELECT"}),
        "window_start": now - 20,
        "window_end": now - 10,
        "flow_id": flow_id,
    })
    upsert_network_flow(conn, {
        "flow_id": flow_id,
        "start_time": now - 30,
        "last_seen": now - 10,
        "src_ip": "192.168.1.99",
        "dst_ip": "10.0.0.20",
        "src_port": 55555,
        "dst_port": 80,
        "protocol": "TCP",
        "http_method": "GET",
        "http_host": "app.internal",
        "packet_count": 5,
        "byte_count": 1024,
        "alert_count": 1,
        "last_alert_id": alert_id,
    })
    write_packet_event(conn, {
        "event_id": "evt-forensic-1",
        "timestamp": now - 10,
        "flow_id": flow_id,
        "src_ip": "192.168.1.99",
        "dst_ip": "10.0.0.20",
        "src_port": 55555,
        "dst_port": 80,
        "protocol": "TCP",
        "packet_len": 16,
        "tcp_flags": 0x18,
        "payload_preview": "GET /?q=UNION",
        "raw_hex": b"GET /?q=UNION\r\n".hex(),
        "alert_id": alert_id,
        "packet_index": 0,
    })

    client = d_app.app.test_client()

    # 1. Threat Hunting preset all_alerted_flows with hours=0
    hunt_resp = client.get("/api/hunting/search?type=preset&preset=all_alerted_flows&hours=0")
    assert hunt_resp.status_code == 200
    hunt = hunt_resp.get_json()
    assert hunt["total"] >= 1
    assert hunt["sources_summary"]["alerts"] >= 1
    assert any(r.get("flow_id") == flow_id and r.get("alert_id") == alert_id for r in hunt["results"])

    # 2. Flow detail includes per-alert evidence, decoded TCP flags, and wire hex dump
    fd_resp = client.get(f"/api/traffic/{flow_id}")
    assert fd_resp.status_code == 200
    fd = fd_resp.get_json()
    assert len(fd["alerts"]) == 1
    assert fd["alerts"][0]["evidence"]["signature"] == "SQL_INJECTION"
    assert fd["alerts"][0]["window_start_str"] is not None
    assert "PSH" in fd["packet_events"][0]["tcp_flags_decoded"]
    assert "ACK" in fd["packet_events"][0]["tcp_flags_decoded"]
    assert "UNION" in fd["packet_events"][0]["hex_dump"]

    # 3. Forensic JSON bundle download
    exp_resp = client.get(f"/api/traffic/{flow_id}/forensics.json")
    assert exp_resp.status_code == 200
    bundle = _json.loads(exp_resp.data.decode("utf-8"))
    assert bundle["flow"]["flow_id"] == flow_id
    assert len(bundle["alerts"]) == 1




