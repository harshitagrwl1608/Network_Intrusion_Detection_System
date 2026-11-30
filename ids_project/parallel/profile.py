"""
parallel/profile.py
-------------------
System resource detection and performance profiling for NetGuard IDS.
Selects adaptive worker counts and queue limits based on CPU cores, available RAM,
and system load.
"""

import os
import math
import logging
from typing import Any

logger = logging.getLogger(__name__)


def get_available_memory_mb() -> float:
    """Read available system memory in MB from /proc/meminfo or fallback."""
    try:
        if os.path.exists("/proc/meminfo"):
            with open("/proc/meminfo", "r") as f:
                for line in f:
                    if line.startswith("MemAvailable:"):
                        parts = line.split()
                        return round(int(parts[1]) / 1024, 1)
                    elif line.startswith("MemFree:") and "mem_free" not in locals():
                        parts = line.split()
                        mem_free = round(int(parts[1]) / 1024, 1)
            if "mem_free" in locals():
                return mem_free
    except Exception:
        pass
    # Fallback default (assume 4096 MB)
    return 4096.0


def get_total_memory_mb() -> float:
    """Read total physical RAM in MB from /proc/meminfo or fallback."""
    try:
        if os.path.exists("/proc/meminfo"):
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        parts = line.split()
                        return round(int(parts[1]) / 1024, 1)
    except Exception:
        pass
    return max(get_available_memory_mb(), 4096.0)


def get_physical_core_count() -> int:
    """Determine distinct physical CPU cores from /proc/cpuinfo (fallback to logical count)."""
    logical = os.cpu_count() or 2
    try:
        if os.path.exists("/proc/cpuinfo"):
            pairs: set[tuple[str, str]] = set()
            phys_id = "0"
            core_id = None
            with open("/proc/cpuinfo", "r", encoding="utf-8") as f:
                for line in f:
                    s = line.strip()
                    if not s:
                        if core_id is not None:
                            pairs.add((phys_id, core_id))
                        phys_id = "0"
                        core_id = None
                        continue
                    if s.startswith("physical id"):
                        phys_id = s.split(":", 1)[1].strip()
                    elif s.startswith("core id"):
                        core_id = s.split(":", 1)[1].strip()
            if core_id is not None:
                pairs.add((phys_id, core_id))
            if pairs:
                return len(pairs)
    except Exception:
        pass
    return logical


def get_cpu_quota_cores() -> float:
    """Check cgroup CPU limits if running inside container, else os.cpu_count()."""
    # cgroup v2
    if os.path.exists("/sys/fs/cgroup/cpu.max"):
        try:
            with open("/sys/fs/cgroup/cpu.max", "r") as f:
                content = f.read().strip().split()
                if len(content) == 2 and content[0] != "max":
                    quota = int(content[0])
                    period = int(content[1])
                    return max(1.0, quota / period)
        except Exception:
            pass

    # cgroup v1
    quota_path = "/sys/fs/cgroup/cpu/cpu.cfs_quota_us"
    period_path = "/sys/fs/cgroup/cpu/cpu.cfs_period_us"
    if os.path.exists(quota_path) and os.path.exists(period_path):
        try:
            with open(quota_path, "r") as f_q, open(period_path, "r") as f_p:
                quota = int(f_q.read().strip())
                period = int(f_p.read().strip())
                if quota > 0 and period > 0:
                    return max(1.0, quota / period)
        except Exception:
            pass

    return float(os.cpu_count() or 2)


def get_system_capabilities() -> dict[str, Any]:
    """Inspect and return hardware capacity, cgroup quota, RAM, and load."""
    logical_cores = os.cpu_count() or 2
    physical_cores = get_physical_core_count()
    quota_cores = get_cpu_quota_cores()
    avail_mem_mb = get_available_memory_mb()
    total_mem_mb = get_total_memory_mb()

    load_1m = 0.0
    load_5m = 0.0
    load_15m = 0.0
    try:
        l1, l5, l15 = os.getloadavg()
        load_1m, load_5m, load_15m = float(l1), float(l5), float(l15)
    except Exception:
        pass

    return {
        "physical_cores": physical_cores,
        "logical_cores": logical_cores,
        "effective_cpu_quota": quota_cores,
        "available_ram_mb": avail_mem_mb,
        "total_ram_mb": total_mem_mb,
        "load_avg_1m": load_1m,
        "load_avg_5m": load_5m,
        "load_avg_15m": load_15m,
    }


def resolve_performance_profile(profile_override: str | None = None, profile_name: str | None = None) -> dict[str, Any]:
    """
    Dynamically scale worker counts, execution mode (thread vs process), ring buffers,
    and kernel socket buffers across low-end VMs up to high-core/high-RAM servers
    with no artificial 4-thread limit.
    """
    caps = get_system_capabilities()
    eff_cores = max(1.0, float(caps["effective_cpu_quota"]))
    logical_cores = max(1, int(caps["logical_cores"]))
    avail_ram_mb = float(caps["available_ram_mb"])
    total_ram_mb = float(caps["total_ram_mb"])
    load_1m = float(caps["load_avg_1m"])

    # Use effective RAM budget so Linux page cache usage doesn't falsely throttle high-RAM servers,
    # while still respecting low-memory conditions.
    ram_budget_mb = avail_ram_mb if avail_ram_mb < 384.0 else max(avail_ram_mb, total_ram_mb * 0.5)

    req_profile = (profile_override or profile_name or os.getenv("IDS_WORKERS", "auto")).lower().strip()

    if req_profile.isdigit():
        selected_workers = max(1, min(max(64, logical_cores * 2), int(req_profile)))
        chosen_name = f"custom ({selected_workers} workers)"
    elif req_profile == "low":
        selected_workers = 1
        chosen_name = "low"
    elif req_profile == "balanced":
        selected_workers = max(1 if eff_cores < 2.0 else 2, int(math.ceil(eff_cores * 0.5)))
        chosen_name = "balanced"
    elif req_profile == "throughput":
        selected_workers = max(1 if eff_cores < 2.0 else 2, int(math.floor(eff_cores - (1 if eff_cores >= 4 else 0))))
        chosen_name = "throughput"
    elif req_profile in ("max", "ultra"):
        selected_workers = max(1, int(math.floor(eff_cores)))
        chosen_name = "ultra-max"
    else:  # 'auto' or unrecognized -> dynamic hardware-proportional scaling
        if avail_ram_mb < 384.0 or total_ram_mb < 1536.0 or eff_cores < 2.0:
            selected_workers = 1
            chosen_name = "low (auto-selected for memory/CPU-constrained host)"
        elif eff_cores <= 4.0 and ram_budget_mb < 4096.0:
            selected_workers = max(2, int(round(eff_cores * 0.75)))
            chosen_name = f"balanced-dynamic ({selected_workers} workers across {eff_cores:.0f} cores)"
        else:
            raw_workers = max(2, int(round(eff_cores - (1.0 if eff_cores >= 4.0 else 0.0))))
            # Only ease back under severe system overload AND tight free RAM
            if load_1m > eff_cores * 2.5 and avail_ram_mb < 768.0:
                raw_workers = max(2, int(raw_workers * 0.75))
            selected_workers = raw_workers
            chosen_name = f"dynamic-scale ({selected_workers} workers across {eff_cores:.0f} cores / {total_ram_mb / 1024.0:.0f}GB RAM)"

    chunk_size = min(1024, max(32, selected_workers * 32))
    queue_max = min(65536, max(500, selected_workers * 1024))
    reorder_max = min(32768, max(200, selected_workers * 512))
    if req_profile == "low":
        chunk_size, queue_max, reorder_max = 32, 500, 200

    live_ring_capacity = min(262144, max(8192, int(min(ram_budget_mb, 32768.0) * 16)))
    if ram_budget_mb >= 16384.0:
        so_rcvbuf_bytes = 32 * 1024 * 1024
    elif ram_budget_mb >= 6144.0:
        so_rcvbuf_bytes = 16 * 1024 * 1024
    elif ram_budget_mb >= 2048.0:
        so_rcvbuf_bytes = 8 * 1024 * 1024
    else:
        so_rcvbuf_bytes = 4 * 1024 * 1024

    adaptive_max_batch = min(512, max(64, selected_workers * 16))
    io_workers = min(32, max(2, selected_workers * 2))
    execution_mode = "process" if (selected_workers >= 4 and ram_budget_mb >= 3072.0) else "thread"

    return {
        "profile": chosen_name,
        "worker_count": selected_workers,
        "chunk_size": chunk_size,
        "queue_max": queue_max,
        "reorder_max": reorder_max,
        "live_ring_capacity": live_ring_capacity,
        "so_rcvbuf_bytes": so_rcvbuf_bytes,
        "adaptive_max_batch": adaptive_max_batch,
        "io_workers": io_workers,
        "execution_mode": execution_mode,
        "system_capabilities": caps,
    }


select_performance_profile = resolve_performance_profile
