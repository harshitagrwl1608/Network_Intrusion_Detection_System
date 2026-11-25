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


