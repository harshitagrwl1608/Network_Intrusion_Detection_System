"""
engine/dns_allowlist.py
-----------------------
Verified, continuously updated DNS exception feed loader for DnsRule (DNS_FREQ).

Sources:
  1. CISA Official .gov Domain Registry (daily CSV from cisagov/dotgov-data)
  2. CIRCL / MISP Security Warninglists (Google, Microsoft, Windows 11, Office 365,
     Apple, CRL/OCSP endpoints, OS Captive Portals)
  3. Local operator exceptions: data/dns_allowlist.txt, IDS_TRUSTED_DOMAINS,
     and non-IP hostnames configured in TRUSTED_HOSTS (e.g. local routers).

Security & Anti-Evasion Guards:
  - Strict RFC hostname validation (HTTPS feeds only, bounded size & minimum entry count).
  - Shared / multi-tenant user hosting (appspot, firebaseio, github.io, cloudfront, etc.)
    is ALWAYS stripped so attackers cannot host C2/DGA under free hosting suffixes.
  - Reserved test/documentation domains (example.com, test, invalid) are NEVER admitted.
  - Exemptions apply ONLY to high-frequency DNS_FREQ alerts; DNS_TUNNEL and DNS_EXFIL
    remain active to catch covert exfiltration or tunneling even under trusted domains.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import os
import re
import time
import weakref
from typing import Any

from engine.blocklist import atomic_write_text

logger = logging.getLogger(__name__)

DNS_ALLOWLIST_MAX_AGE_HOURS = 24
_MAX_FEED_BYTES = 16 * 1024 * 1024
_ACTIVE_DNS_RULES: weakref.WeakSet[Any] = weakref.WeakSet()


def register_allowlist_target(rule: Any) -> None:
    """Track an active DnsRule instance weakly so hot-reload never leaks old engines."""
    if rule is not None and hasattr(rule, "set_trusted_freq_domains"):
        _ACTIVE_DNS_RULES.add(rule)


def notify_allowlist_reload(domains: frozenset[str]) -> None:
    """Notify active DnsRule instances of an updated trusted DNS allowlist."""
    for rule in list(_ACTIVE_DNS_RULES):
        try:
            rule.set_trusted_freq_domains(domains)
        except Exception as exc:
            logger.debug("Allowlist reload target failed: %s", exc)

_HOSTNAME_RE = re.compile(
    r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)

# Multi-tenant / user-controllable SaaS & Dynamic DNS platforms that MUST NOT be
# blanket-exempted from DNS anomaly frequency monitoring (evasion protection).
_MULTI_TENANT_BLOCKED_SUFFIXES: tuple[str, ...] = (
    "appspot.com",
    "firebaseio.com",
    "firebaseapp.com",
    "web.app",
    "blogspot.com",
    "googleusercontent.com",
    "withgoogle.com",
    "googledrive.com",
    "cloudfunctions.net",
    "run.app",
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "bitbucket.io",
    "pages.dev",
    "workers.dev",
    "r2.dev",
    "herokuapp.com",
    "netlify.app",
    "vercel.app",
    "cloudfront.net",
    "s3.amazonaws.com",
    "amazonaws.com",
    "azurewebsites.net",
    "blob.core.windows.net",
    "cloudapp.azure.com",
    "duckdns.org",
    "no-ip.com",
    "dyndns.org",
    "ngrok.io",
    "ngrok-free.app",
)

# Reserved documentation / test zones (never exempt so test fixtures & synthetic eval remain active).
_RESERVED_SYNTHETIC_SUFFIXES: tuple[str, ...] = (
    "example.com",
    "example.org",
    "example.net",
    "example.edu",
    "example",
    "test",
    "invalid",
    "localhost",
)

# Minimal high-confidence offline baseline before external feed refresh completes.
BUILTIN_CORE_TRUSTED_DOMAINS: frozenset[str] = frozenset({
    "googleapis.com",
    "gstatic.com",
    "google.com",
    "google.internal",
    "pki.goog",
    "clients6.google.com",
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "msftconnecttest.com",
    "live.com",
    "office.com",
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "ip-api.com",
})

TRUSTED_DNS_FEEDS: tuple[dict[str, Any], ...] = (
    {
        "id": "cisa_dotgov",
        "name": "US CISA .gov Official Registry",
        "category": "government",
        "url": "https://raw.githubusercontent.com/cisagov/dotgov-data/main/current-full.csv",
        "format": "csv_gov",
        "min_entries": 5000,
    },
    {
        "id": "misp_google",
        "name": "CIRCL MISP Known Google Domains",
        "category": "security_warninglist",
        "url": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/google/list.json",
        "format": "misp_json",
        "min_entries": 500,
    },
    {
        "id": "misp_microsoft",
        "name": "CIRCL MISP Known Microsoft Domains",
        "category": "security_warninglist",
        "url": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/microsoft/list.json",
        "format": "misp_json",
        "min_entries": 50,
    },
    {
        "id": "misp_ms_win11",
        "name": "CIRCL MISP Windows 11 System Endpoints",
        "category": "security_warninglist",
        "url": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/microsoft-win11-connection-endpoints/list.json",
        "format": "misp_json",
        "min_entries": 30,
    },
    {
        "id": "misp_ms_o365",
        "name": "CIRCL MISP Microsoft 365 Infrastructure",
        "category": "security_warninglist",
        "url": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/microsoft-office365/list.json",
        "format": "misp_json",
        "min_entries": 30,
    },
    {
        "id": "misp_apple",
        "name": "CIRCL MISP Apple Infrastructure Domains",
        "category": "security_warninglist",
        "url": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/apple-domains/list.json",
        "format": "misp_json",
        "min_entries": 100,
    },
    {
        "id": "misp_crl_ocsp",
        "name": "CIRCL MISP TLS CRL & OCSP Endpoints",
        "category": "security_warninglist",
        "url": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/crl-hostname/list.json",
        "format": "misp_json",
        "min_entries": 25,
    },
    {
        "id": "misp_captive_portals",
        "name": "CIRCL MISP OS Captive Portal Checks",
        "category": "security_warninglist",
        "url": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/captive-portals/list.json",
        "format": "misp_json",
        "min_entries": 10,
    },
)


def _resolve_project_path(path: str | None) -> str | None:
    """Resolve relative data paths against ids_project/ root when launched from repo root."""
    if not path:
        return path
    if os.path.isabs(path) or os.path.exists(path):
        return path
    proj_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidate = os.path.join(proj_root, path)
    if os.path.exists(candidate) or (os.path.basename(os.path.dirname(path)) == "data" and os.path.isdir(os.path.join(proj_root, "data"))):
        return candidate
    return path


def _is_ip_literal(value: str) -> bool:
    if not value:
        return False
    candidate = value.split("/", 1)[0].strip()
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _matches_suffix(domain: str, suffixes: tuple[str, ...]) -> bool:
    return any(domain == s or domain.endswith("." + s) for s in suffixes)


def sanitize_domain_candidate(raw: str, *, allow_local: bool = False) -> tuple[str | None, str | None]:
    """
    Validate and normalize a candidate trusted domain.
    Returns (normalized_domain, rejection_reason).
    """
    if not isinstance(raw, str):
        return None, "invalid_type"
    d = raw.strip().rstrip(".").lower()
    if not d or " " in d or "*" in d or "/" in d or ":" in d:
        return None, "invalid_syntax"
    if _is_ip_literal(d):
        return None, "ip_literal"
    if not _HOSTNAME_RE.fullmatch(d):
        if not (allow_local and "." in d and all(lbl and len(lbl) <= 63 for lbl in d.split("."))):
            return None, "invalid_hostname"
    if _matches_suffix(d, _RESERVED_SYNTHETIC_SUFFIXES):
        return None, "reserved_test_domain"
    if _matches_suffix(d, _MULTI_TENANT_BLOCKED_SUFFIXES):
        return None, "multi_tenant_shared_hosting"
    return d, None


def _parse_feed_payload(feed: dict[str, Any], text: str) -> dict[str, Any]:
    """Parse and strictly validate entries from a CISA CSV or MISP warninglist JSON."""
    fmt = feed["format"]
    raw_candidates: list[str] = []
    version = ""

    if fmt == "csv_gov":
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames or "Domain name" not in reader.fieldnames:
            raise ValueError("Missing 'Domain name' column in CISA CSV")
        for row in reader:
            val = (row.get("Domain name") or "").strip().lower()
            if val.endswith(".gov"):
                raw_candidates.append(val)
        version = time.strftime("%Y-%m-%d", time.gmtime())
    elif fmt == "misp_json":
        payload = json.loads(text)
        if not isinstance(payload, dict) or not isinstance(payload.get("list"), list):
            raise ValueError("Invalid MISP warninglist JSON schema")
        version = str(payload.get("version") or "")
        for item in payload["list"]:
            if isinstance(item, str):
                # MISP lists can contain host|ip pairs or URLs cleanly extractable if domain-only
                token = item.strip()
                if token and "/" not in token and "|" not in token:
                    raw_candidates.append(token)
    else:
        raise ValueError(f"Unsupported feed format: {fmt}")

    admitted: list[str] = []
    seen: set[str] = set()
    rejected_shared = 0
    rejected_other = 0
    for cand in raw_candidates:
        clean, reason = sanitize_domain_candidate(cand, allow_local=False)
        if clean is not None:
            if clean not in seen:
                seen.add(clean)
                admitted.append(clean)
        elif reason == "multi_tenant_shared_hosting":
            rejected_shared += 1
        else:
            rejected_other += 1

    min_entries = int(feed.get("min_entries", 1))
    if len(admitted) < min_entries:
        raise ValueError(
            f"Feed {feed['id']} yielded {len(admitted)} entries (< min_entries={min_entries})"
        )

    return {
        "id": feed["id"],
        "name": feed["name"],
        "category": feed["category"],
        "url": feed["url"],
        "version": version,
        "admitted_count": len(admitted),
        "rejected_shared_count": rejected_shared,
        "rejected_other_count": rejected_other,
        "status": "verified",
        "fetched_at": int(time.time()),
        "domains": sorted(admitted),
    }


def _collapse_parent_suffixes(domains: list[str] | set[str]) -> list[str]:
    """Keep minimal exact parents when the parent domain itself is already in the set."""
    s = {d.lower().strip(".") for d in domains if d}
    collapsed: list[str] = []
    for d in sorted(s, key=lambda x: (x.count("."), x)):
        parts = d.split(".")
        has_trusted_parent = False
        for idx in range(1, len(parts) - 1):
            if ".".join(parts[idx:]) in s:
                has_trusted_parent = True
                break
        if not has_trusted_parent:
            collapsed.append(d)
    return collapsed


def refresh_dns_allowlist(
    cache_path: str = "data/dns_allowlist_cache.json",
    timeout_s: float = 12.0,
) -> dict[str, Any]:
    """
    Download and verify all authoritative CISA .gov & CIRCL MISP warninglists over HTTPS.
    Writes verified cache atomically to cache_path and preserves prior verified sources
    if any individual upstream feed temporarily fails.
    """
    import requests

    existing_sources: dict[str, Any] = {}
    cache_path = _resolve_project_path(cache_path) or cache_path
    if cache_path and os.path.exists(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as cf:
                old = json.load(cf)
                if isinstance(old, dict) and isinstance(old.get("sources"), dict):
                    existing_sources = old["sources"]
        except Exception:
            existing_sources = {}

    sources_out: dict[str, Any] = {}
    for feed in TRUSTED_DNS_FEEDS:
        fid = feed["id"]
        url = feed["url"]
        if not url.startswith("https://"):
            logger.error("Rejected non-HTTPS allowlist URL for %s: %s", fid, url)
            continue
        try:
            resp = requests.get(url, timeout=timeout_s)
            resp.raise_for_status()
            if len(resp.content) > _MAX_FEED_BYTES:
                raise ValueError(f"Feed {fid} exceeds max allowed size ({len(resp.content)} bytes)")
            parsed = _parse_feed_payload(feed, resp.text)
            sources_out[fid] = parsed
            logger.info(
                "Verified DNS allowlist feed %s (v%s): %d admitted, %d shared-hosting rejected",
                fid, parsed["version"], parsed["admitted_count"], parsed["rejected_shared_count"],
            )
        except Exception as exc:
            logger.warning("DNS allowlist refresh failed for %s: %s", fid, exc)
            if fid in existing_sources:
                prev = dict(existing_sources[fid])
                prev["status"] = f"cached_fallback ({exc})"
                sources_out[fid] = prev
            else:
                sources_out[fid] = {
                    "id": fid,
                    "name": feed["name"],
                    "category": feed["category"],
                    "url": url,
                    "version": "",
                    "admitted_count": 0,
                    "rejected_shared_count": 0,
                    "status": f"unavailable ({exc})",
                    "fetched_at": 0,
                    "domains": [],
                }

    doc = {
        "schema_version": 1,
        "updated_at": time.time(),
        "sources": sources_out,
    }
    if cache_path:
        atomic_write_text(cache_path, json.dumps(doc))
    return doc


def _read_custom_allowlist_file(custom_path: str | None) -> list[str]:
    custom_path = _resolve_project_path(custom_path)
    entries: list[str] = []
    if not custom_path or not os.path.exists(custom_path):
        return entries
    try:
        with open(custom_path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.split("#", 1)[0].strip()
                if not s:
                    continue
                clean, _ = sanitize_domain_candidate(s, allow_local=True)
                if clean:
                    entries.append(clean)
    except Exception as exc:
        logger.warning("Could not read custom DNS allowlist %s: %s", custom_path, exc)
    return entries


def save_custom_allowlist_entry(custom_path: str, domain: str, remove: bool = False) -> tuple[bool, str]:
    """Validate and add or remove a local/custom domain exception atomically."""
    custom_path = _resolve_project_path(custom_path) or custom_path
    clean, reason = sanitize_domain_candidate(domain, allow_local=True)
    if clean is None:
        return False, f"Rejected domain ({reason})"

    existing: list[str] = []
    if os.path.exists(custom_path):
        existing = _read_custom_allowlist_file(custom_path)

    existing_set = set(existing)
    if remove:
        existing_set.discard(clean)
        msg = f"Removed '{clean}' from custom DNS exceptions"
    else:
        existing_set.add(clean)
        msg = f"Added verified local exception '{clean}'"

    lines = [
        "# NetGuard Verified Local DNS Exceptions (exempt from DNS_FREQ only)",
        "# Syntax: one trusted hostname or domain per line. Shared hosting is blocked.",
        *sorted(existing_set),
    ]
    atomic_write_text(custom_path, "\n".join(lines) + "\n")
    return True, msg


def get_allowlist_metadata(
    custom_path: str = "data/dns_allowlist.txt",
    cache_path: str = "data/dns_allowlist_cache.json",
    trusted_hosts: set[str] | tuple[str, ...] | None = None,
    trusted_domains_cfg: set[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Return status, source versions, counts, and local custom exceptions for dashboard API."""
    sources_summary: list[dict[str, Any]] = []
    updated_at = 0.0
    total_feed_domains = 0

    doc = None
    cache_path = _resolve_project_path(cache_path) or cache_path
    custom_path = _resolve_project_path(custom_path) or custom_path
    if cache_path and os.path.exists(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as cf:
                doc = json.load(cf)
        except Exception:
            doc = None

    raw_sources = (doc or {}).get("sources") or {}
    updated_at = float((doc or {}).get("updated_at") or 0.0)
    for feed in TRUSTED_DNS_FEEDS:
        fid = feed["id"]
        src = raw_sources.get(fid) or {}
        count = int(src.get("admitted_count") or len(src.get("domains") or []))
        total_feed_domains += count
        sources_summary.append({
            "id": fid,
            "name": feed["name"],
            "category": feed["category"],
            "url": feed["url"],
            "version": src.get("version") or "—",
            "admitted_count": count,
            "rejected_shared_count": int(src.get("rejected_shared_count") or 0),
            "status": src.get("status") or "not_downloaded",
            "fetched_at": int(src.get("fetched_at") or 0),
        })

    custom_entries = sorted(set(_read_custom_allowlist_file(custom_path)))
    host_domains: list[str] = []
    for h in list(trusted_hosts or ()) + list(trusted_domains_cfg or ()):
        clean, _ = sanitize_domain_candidate(str(h), allow_local=True)
        if clean:
            host_domains.append(clean)

    merged = load_dns_allowlist(
        custom_path=custom_path,
        cache_path=cache_path,
        trusted_hosts=trusted_hosts,
        trusted_domains_cfg=trusted_domains_cfg,
        download_if_stale=False,
    )

    return {
        "updated_at": updated_at,
        "max_age_hours": DNS_ALLOWLIST_MAX_AGE_HOURS,
        "stale": (not updated_at) or ((time.time() - updated_at) / 3600.0 > DNS_ALLOWLIST_MAX_AGE_HOURS),
        "total_active_domains": len(merged),
        "total_feed_domains": total_feed_domains,
        "builtin_core_count": len(BUILTIN_CORE_TRUSTED_DOMAINS),
        "custom_exceptions": custom_entries,
        "trusted_host_domains": sorted(set(host_domains)),
        "sources": sources_summary,
    }


def load_dns_allowlist(
    custom_path: str = "data/dns_allowlist.txt",
    cache_path: str = "data/dns_allowlist_cache.json",
    trusted_hosts: set[str] | tuple[str, ...] | None = None,
    trusted_domains_cfg: set[str] | tuple[str, ...] | None = None,
    download_if_stale: bool = False,
    max_age_hours: float = DNS_ALLOWLIST_MAX_AGE_HOURS,
) -> frozenset[str]:
    """
    Build the O(1)-lookup frozenset of verified domains exempt from high-frequency DNS_FREQ noise.
    Never performs network I/O unless download_if_stale=True.
    """
    cache_path = _resolve_project_path(cache_path) or cache_path
    custom_path = _resolve_project_path(custom_path) or custom_path
    if download_if_stale:
        needs_dl = not (cache_path and os.path.exists(cache_path))
        if not needs_dl:
            try:
                age_h = (time.time() - os.path.getmtime(cache_path)) / 3600.0
                needs_dl = age_h > max_age_hours
            except OSError:
                needs_dl = True
        if needs_dl:
            refresh_dns_allowlist(cache_path=cache_path)

    domains: set[str] = set(BUILTIN_CORE_TRUSTED_DOMAINS)

    # Cached verified government + MISP feeds (re-sanitized on read for defense-in-depth)
    if cache_path and os.path.exists(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as cf:
                doc = json.load(cf)
            for src in (doc.get("sources") or {}).values():
                for cand in (src.get("domains") or []):
                    clean, _ = sanitize_domain_candidate(cand, allow_local=False)
                    if clean:
                        domains.add(clean)
        except Exception as exc:
            logger.warning("Failed reading DNS allowlist cache %s: %s", cache_path, exc)

    # Custom user file & explicit TRUSTED_HOSTS / TRUSTED_DOMAINS (e.g. reliance.reliance)
    for cand in _read_custom_allowlist_file(custom_path):
        domains.add(cand)

    for raw in list(trusted_hosts or ()) + list(trusted_domains_cfg or ()):
        clean, _ = sanitize_domain_candidate(str(raw), allow_local=True)
        if clean:
            domains.add(clean)

    # Recompute collapsed parent set for fast lookup + compact memory
    return frozenset(_collapse_parent_suffixes(domains))


def is_trusted_freq_domain(domain_lower: str, trusted_set: frozenset[str] | set[str]) -> bool:
    """
    Check in O(label depth) whether `domain_lower` matches or is a subdomain of any
    domain in `trusted_set`. Example: daily-cloudcode-pa.googleapis.com -> googleapis.com (hit).
    """
    if not domain_lower or not trusted_set:
        return False
    d = domain_lower.rstrip(".").lower()
    if d in trusted_set:
        return True
    parts = d.split(".")
    for idx in range(1, len(parts) - 1):
        suffix = ".".join(parts[idx:])
        if suffix in trusted_set:
            return True
    return False
