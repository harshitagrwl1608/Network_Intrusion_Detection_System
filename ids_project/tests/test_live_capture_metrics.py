"""
tests/test_live_capture_metrics.py
----------------------------------
Unit and integration tests for NetGuard IDS live capture processing instrumentation.
Verifies all 10 required counters, latency percentiles, throughput rates,
thread-safety, bounded memory guarantees, JSON snapshots, and CSV timeseries.
"""

import os
import sys
import time
import json
import csv
import threading
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from capture.metrics import PacketProcessingMetrics


class TestPacketProcessingMetricsCounters:
    """Verifies all 10 required counters and performance metrics."""

    def test_01_initial_counter_state(self):
        m = PacketProcessingMetrics(latency_ring_size=1000)
        s = m.get_snapshot()
        c = s["counters"]
        assert c["callback_packets"] == 0
        assert c["extracted_packets"] == 0
        assert c["ignored_packets"] == 0
        assert c["engine_submissions"] == 0
        assert c["completed_checks"] == 0
        assert c["failed_checks"] == 0
        assert c["extraction_exceptions"] == 0
        assert c["engine_exceptions"] == 0
        assert s["latency"]["total_processing_time_seconds"] == 0.0
        assert s["latency"]["max_latency_us"] == 0.0

    def test_02_counters_hot_path_increments(self):
        m = PacketProcessingMetrics(latency_ring_size=1000)

        # 10 callback packets
        for _ in range(10):
            m.record_callback()

        # 7 extractions succeed
        for _ in range(7):
            m.record_extraction_success()
            m.record_engine_submission()

        # 2 ignored packets (e.g. non-IP/ARP)
        for _ in range(2):
            m.record_ignored()

        # 1 extraction exception
        m.record_extraction_exception(ValueError("corrupt packet header"))

        # Of the 7 submissions: 6 succeed, 1 fails in detection engine
        for i in range(6):
            m.record_check_completed(0.000100)  # 100 microseconds
        m.record_engine_exception(RuntimeError("rule error"), duration_s=0.000200)

        s = m.get_snapshot()
        c = s["counters"]
        assert c["callback_packets"] == 10
        assert c["extracted_packets"] == 7
        assert c["ignored_packets"] == 2
        assert c["extraction_exceptions"] == 1
        assert c["engine_submissions"] == 7
        assert c["completed_checks"] == 6
        assert c["engine_exceptions"] == 1
        assert c["failed_checks"] == 2  # 1 extraction + 1 engine

        # Integrity checks
        assert s["integrity_checks"]["callback_equals_extracted_plus_ignored_plus_errors"] is True
        assert s["integrity_checks"]["submissions_equal_extracted"] is True
        assert s["integrity_checks"]["submissions_equal_completed_plus_engine_exceptions"] is True

    def test_03_total_and_max_latency_recording(self):
        m = PacketProcessingMetrics(latency_ring_size=1000)

        m.record_callback()
        m.record_extraction_success()
        m.record_engine_submission()
        m.record_check_completed(0.000050)  # 50 us

        m.record_callback()
        m.record_extraction_success()
        m.record_engine_submission()
        m.record_check_completed(0.000250)  # 250 us (peak)

        m.record_callback()
        m.record_extraction_success()
        m.record_engine_submission()
        m.record_check_completed(0.000080)  # 80 us

        s = m.get_snapshot()
        lat = s["latency"]
        assert pytest.approx(lat["total_processing_time_seconds"], abs=1e-6) == 0.000380
        assert pytest.approx(lat["max_latency_us"], abs=0.1) == 250.0
        assert pytest.approx(lat["avg_latency_us"], abs=0.1) == (380.0 / 3)

    def test_04_latency_percentiles_calculation(self):
        # Insert known distribution: 100 samples from 1 us to 100 us
        m = PacketProcessingMetrics(latency_ring_size=1000)
        for i in range(1, 101):
            m.record_callback()
            m.record_extraction_success()
            m.record_engine_submission()
            m.record_check_completed(i / 1_000_000.0)

        s = m.get_snapshot()
        lat = s["latency"]
        assert pytest.approx(lat["p50_latency_us"], abs=2.0) == 50.0
        assert pytest.approx(lat["p95_latency_us"], abs=2.0) == 95.0
        assert pytest.approx(lat["p99_latency_us"], abs=2.0) == 99.0
        assert pytest.approx(lat["max_latency_us"], abs=0.1) == 100.0

    def test_05_bounded_memory_ring_buffer(self):
        # Ring buffer size = 100. Add 500 samples.
        ring_size = 100
        m = PacketProcessingMetrics(latency_ring_size=ring_size)

        for i in range(500):
            m.record_check_completed(0.000010)

        assert len(m._latencies) == ring_size
        assert m._latency_sample_count == 500
        # Snapshot still executes cleanly and bounded
        s = m.get_snapshot()
        assert s["counters"]["completed_checks"] == 500

    def test_06_current_and_peak_pps_rates(self):
        t0 = 1000.0
        m = PacketProcessingMetrics(latency_ring_size=1000, start_time=t0)

        # Simulate 12,000 packets delivered and processed in second 1
        for _ in range(12000):
            m.record_callback()
            m.record_extraction_success()
            m.record_engine_submission()
            m.record_check_completed(0.000010)

        pt1 = m.tick(now=t0 + 1.0)
        assert pt1["callback_pps"] == 12000.0
        assert pt1["extraction_pps"] == 12000.0
        assert pt1["engine_pps"] == 12000.0
        assert m._peak_engine_pps == 12000.0

        # Second 2: burst of 15,000 packets
        for _ in range(15000):
            m.record_callback()
            m.record_extraction_success()
            m.record_engine_submission()
            m.record_check_completed(0.000010)

        pt2 = m.tick(now=t0 + 2.0)
        assert pt2["engine_pps"] == 15000.0
        assert m._peak_engine_pps == 15000.0

        # Second 3: lower rate of 6,000 packets
        for _ in range(6000):
            m.record_callback()
            m.record_extraction_success()
            m.record_engine_submission()
            m.record_check_completed(0.000010)

        pt3 = m.tick(now=t0 + 3.0)
        assert pt3["engine_pps"] == 6000.0
        # Peak rate remains 15,000
        assert m._peak_engine_pps == 15000.0

    def test_07_thread_safety_multi_threaded_hot_path(self):
        m = PacketProcessingMetrics(latency_ring_size=5000)
        num_threads = 4
        packets_per_thread = 2500

        def worker():
            for _ in range(packets_per_thread):
                m.record_callback()
                m.record_extraction_success()
                m.record_engine_submission()
                m.record_check_completed(0.000020)

        threads = [threading.Thread(target=worker) for _ in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        s = m.get_snapshot()
        expected = num_threads * packets_per_thread
        assert s["counters"]["callback_packets"] == expected
        assert s["counters"]["extracted_packets"] == expected
        assert s["counters"]["completed_checks"] == expected

    def test_08_save_json_and_csv_deliverables(self, tmp_path):
        m = PacketProcessingMetrics(latency_ring_size=1000)
        for i in range(10):
            m.record_callback()
            m.record_extraction_success()
            m.record_engine_submission()
            m.record_check_completed(0.000050)
        m.tick(now=time.monotonic() + 1.0)

        json_file = str(tmp_path / "metrics.json")
        tp_csv = str(tmp_path / "throughput.csv")
        lat_csv = str(tmp_path / "latency.csv")

        m.save_json(json_file)
        m.save_timeseries_csv(tp_csv, lat_csv)

        assert os.path.exists(json_file)
        assert os.path.exists(tp_csv)
        assert os.path.exists(lat_csv)

        with open(json_file, "r") as f:
            data = json.load(f)
        assert "counters" in data
        assert "throughput" in data
        assert "latency" in data
        assert data["counters"]["completed_checks"] == 10

        with open(tp_csv, "r") as f:
            rows = list(csv.reader(f))
        assert len(rows) >= 2  # header + at least 1 point
        assert rows[0][0] == "timestamp_rel_s"
        assert rows[0][1] == "callback_pps"

        with open(lat_csv, "r") as f:
            lat_rows = list(csv.reader(f))
        assert len(lat_rows) >= 2
        assert lat_rows[0][0] == "timestamp_rel_s"
        assert lat_rows[0][1] == "avg_latency_us"

    def test_09_format_summary_readable(self):
        m = PacketProcessingMetrics(latency_ring_size=1000)
        m.record_callback()
        m.record_extraction_success()
        m.record_engine_submission()
        m.record_check_completed(0.000050)

        summary = m.format_summary()
        assert "NETGUARD IDS — LIVE CAPTURE PROCESSING METRICS SUMMARY" in summary
        assert "Callback Packets Delivered" in summary
        assert "Completed Engine Checks" in summary


class TestStartSniffInstrumentation:
    """Verifies that start_sniff correctly instruments the live packet callback."""

    def test_start_sniff_invokes_metrics(self, monkeypatch):
        from unittest.mock import MagicMock
        import capture.sniffer as sniffer_mod
        from scapy.all import Ether, IP, UDP, Raw

        # Build 3 sample packets (2 valid IP/UDP, 1 non-IP ARP or unknown)
        pkt1 = Ether() / IP(src="192.168.1.10", dst="192.168.1.20") / UDP(sport=1000, dport=2000) / Raw(load=b"test1")
        pkt2 = Ether() / IP(src="192.168.1.10", dst="192.168.1.20") / UDP(sport=1000, dport=2000) / Raw(load=b"test2")
        pkt3 = Ether(type=0x88f7)  # Precision Time Protocol (non-IP, non-ARP -> ignored)

        captured_packets = [pkt1, pkt2, pkt3]

        def fake_sniff(**kwargs):
            prn = kwargs.get("prn")
            for p in captured_packets:
                prn(p)

        monkeypatch.setattr(sniffer_mod, "sniff", fake_sniff)

        mock_engine = MagicMock()
        metrics = PacketProcessingMetrics(latency_ring_size=100)

        sniffer_mod.start_sniff(
            interface="fake0",
            rule_engine=mock_engine,
            metrics=metrics,
        )

        s = metrics.get_snapshot()
        c = s["counters"]
        assert c["callback_packets"] == 3
        assert c["extracted_packets"] == 2
        assert c["ignored_packets"] == 1
        assert c["engine_submissions"] == 2
        assert c["completed_checks"] == 2
        assert c["failed_checks"] == 0
        assert mock_engine.check.call_count == 2


class TestDashboardMetricsApi:
    """Verifies that the Flask /api/metrics route works."""

    def test_api_metrics_endpoint(self):
        from dashboard.app import app
        client = app.test_client()
        resp = client.get("/api/metrics")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "counters" in data
        assert "throughput" in data
        assert "latency" in data
        assert "capture_pipeline" in data
        assert "callback_packets" in data["counters"]


class TestHybridCaptureAndParity:
    """Verify adaptive hybrid live extraction preserves 100% Scapy parity."""

    def test_fast_extract_matches_scapy_extract_parity(self):
        from scapy.all import Ether, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, Dot1Q, Raw
        from capture.sniffer import _extract, _fast_extract

        ts = 1700000100.25
        samples = [
            Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff") / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80, flags="S", seq=100, window=8192) / Raw(load=b"GET / HTTP/1.1\r\n"),
            Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff") / IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=54321, dport=53) / DNS(id=42, qr=0, qd=DNSQR(qname="example.com")),
            Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff") / IP(src="10.0.0.1", dst="10.0.0.3") / ICMP(type=8, code=0) / Raw(load=b"pingdata"),
            Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff") / ARP(psrc="10.0.0.1", hwsrc="00:11:22:33:44:55", pdst="10.0.0.2"),
            Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff") / Dot1Q(vlan=10) / IP(src="10.0.0.5", dst="10.0.0.6") / UDP(sport=5000, dport=5001) / Raw(load=b"vlanpayload"),
            Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff") / IP(src="10.0.0.7", dst="10.0.0.8", proto=253) / Raw(load=b"exp_payload_bytes"),
        ]
        compare_keys = [
            "type", "src_ip", "dst_ip", "src_mac", "src_port", "dst_port",
            "protocol", "syn_flag", "initial_syn", "tcp_flags", "tcp_seq",
            "icmp_type", "icmp_code", "dns_query", "payload", "payload_len",
        ]
        for pkt in samples:
            raw = bytes(pkt)
            s_rec = _extract(Ether(raw), capture_ts=ts)
            f_rec = _fast_extract(raw, capture_ts=ts, linktype=1)
            assert f_rec is not None
            for k in compare_keys:
                assert f_rec.get(k) == s_rec.get(k), f"Mismatch on key {k} for {pkt.summary()}"

    def test_hybrid_extract_routes_fragments_to_scapy_and_filters_l2(self):
        from scapy.all import Ether, IP, UDP, Raw
        from capture.sniffer import _hybrid_extract_raw

        normal_raw = bytes(Ether() / IP(src="192.168.1.10", dst="192.168.1.20") / UDP(sport=1111, dport=2222) / Raw(load=b"hi"))
        frag_raw = bytes(Ether() / IP(src="192.168.1.10", dst="192.168.1.20", id=777, flags="MF", frag=0) / UDP(sport=1111, dport=2222) / Raw(load=b"frag1"))
        ptp_raw = bytes(Ether(type=0x88f7) / Raw(load=b"\x00\x02"))

        rec_n, tag_n = _hybrid_extract_raw(normal_raw, capture_ts=1700000000.0)
        assert tag_n == "fast" and rec_n["src_ip"] == "192.168.1.10"

        rec_f, tag_f = _hybrid_extract_raw(frag_raw, capture_ts=1700000000.0)
        assert tag_f == "scapy_fallback" and rec_f["ip_fragmented"] is True

        rec_p, tag_p = _hybrid_extract_raw(ptp_raw, capture_ts=1700000000.0)
        assert rec_p is None and tag_p == "ignored"

    def test_adaptive_mode_selection_and_buffered_af_packet_loop(self):
        from unittest.mock import MagicMock
        from scapy.all import Ether, IP, TCP, UDP, Raw
        from capture.sniffer import _select_adaptive_mode, _run_af_packet_capture

        assert _select_adaptive_mode(50.0, 2, 16384) == ("HYBRID_NORMAL", 1)
        assert _select_adaptive_mode(450.0, 10, 16384) == ("HYBRID_BATCHED", 32)
        assert _select_adaptive_mode(1500.0, 20, 16384) == ("HIGH_THROUGHPUT_BURST", 64)
        assert _select_adaptive_mode(1500.0, 20, 16384, max_batch=256) == ("HIGH_THROUGHPUT_BURST", 256)
        assert _select_adaptive_mode(50.0, 11000, 16384) == ("HIGH_THROUGHPUT_BURST", 64)

        frames = [
            bytes(Ether() / IP(src="10.1.1.1", dst="10.1.1.2") / TCP(sport=4444, dport=80, flags="S") / Raw(load=b"abc")),
            bytes(Ether(type=0x88cc) / Raw(load=b"lldp_skip")),  # filtered out at L2 reader
            bytes(Ether() / IP(src="10.1.1.3", dst="10.1.1.4", id=99, flags="MF", frag=0) / UDP(sport=500, dport=600) / Raw(load=b"xyz")),
        ]

        class _FakeSocket:
            def __init__(self, items):
                self._items = list(items)
            def recv(self, _bufsize):
                if self._items:
                    return self._items.pop(0)
                return b""
            def getsockopt(self, *_args):
                return b"\x00" * 8
            def close(self):
                pass

        m = PacketProcessingMetrics(latency_ring_size=64)
        eng = MagicMock()
        _run_af_packet_capture(
            interface="mock0",
            rule_engine=eng,
            metrics=m,
            count=2,
            timeout=3,
            sock_factory=lambda _iface: _FakeSocket(frames),
            queue_capacity=256,
        )
        snap = m.get_snapshot()
        assert snap["counters"]["callback_packets"] == 2
        assert snap["counters"]["extracted_packets"] == 2
        assert snap["capture_pipeline"]["backend"] == "af_packet_hybrid"
        assert snap["capture_pipeline"]["fast_parsed_packets"] == 1
        assert snap["capture_pipeline"]["scapy_fallback_packets"] == 1
        assert eng.check.call_count == 2

    def test_dynamic_profile_scaling_multi_core_high_ram(self, monkeypatch):
        """Verify profile dynamically scales beyond 4 threads on high-core / high-RAM systems."""
        import parallel.profile as prof_mod

        # High-spec 32-core / 64GB RAM server
        monkeypatch.setattr(
            prof_mod,
            "get_system_capabilities",
            lambda: {
                "physical_cores": 16,
                "logical_cores": 32,
                "effective_cpu_quota": 32.0,
                "available_ram_mb": 49152.0,
                "total_ram_mb": 65536.0,
                "load_avg_1m": 1.2,
                "load_avg_5m": 1.1,
                "load_avg_15m": 1.0,
            },
        )
        p_srv = prof_mod.resolve_performance_profile("auto")
        assert p_srv["worker_count"] == 31
        assert p_srv["execution_mode"] == "process"
        assert p_srv["io_workers"] == 32
        assert p_srv["so_rcvbuf_bytes"] == 32 * 1024 * 1024
        assert p_srv["live_ring_capacity"] == 262144
        assert p_srv["adaptive_max_batch"] >= 256

        # Cache-heavy 8-core / 16GB box with low MemAvailable (should NOT drop to 1 worker)
        monkeypatch.setattr(
            prof_mod,
            "get_system_capabilities",
            lambda: {
                "physical_cores": 4,
                "logical_cores": 8,
                "effective_cpu_quota": 8.0,
                "available_ram_mb": 1100.0,
                "total_ram_mb": 16384.0,
                "load_avg_1m": 2.0,
                "load_avg_5m": 1.8,
                "load_avg_15m": 1.5,
            },
        )
        p_cached = prof_mod.resolve_performance_profile("auto")
        assert p_cached["worker_count"] == 7
        assert p_cached["execution_mode"] == "process"

        # Truly constrained 1-core / 1GB VM (should protect stability with 1 worker)
        monkeypatch.setattr(
            prof_mod,
            "get_system_capabilities",
            lambda: {
                "physical_cores": 1,
                "logical_cores": 1,
                "effective_cpu_quota": 1.0,
                "available_ram_mb": 300.0,
                "total_ram_mb": 1024.0,
                "load_avg_1m": 0.9,
                "load_avg_5m": 0.7,
                "load_avg_15m": 0.6,
            },
        )
        p_small = prof_mod.resolve_performance_profile("auto")
        assert p_small["worker_count"] == 1
        assert p_small["execution_mode"] == "thread"

        # Explicit numeric worker count override
        p_custom = prof_mod.resolve_performance_profile("24")
        assert p_custom["worker_count"] == 24
