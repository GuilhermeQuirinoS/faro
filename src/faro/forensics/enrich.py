"""IP enrichment — online security intelligence APIs with disk cache.

Design principles (ADR-003):

* One lightweight client function per data source.
* Every function returns ``{}`` on error / missing key / rate-limit —
  **never** raises, so the forensic pipeline never breaks.
* ``CachedEnricher`` stores responses in ``evidence/enrichment/{ip}.json``
  and replays from cache on subsequent calls (no network hit).
* Timeouts are short (5 s connect, 10 s read) so a dead upstream
  doesn't stall the investigation.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

import httpx
import polars as pl

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Per-source client functions
# ---------------------------------------------------------------------------

TIMEOUT = httpx.Timeout(5.0, read=10.0)


def _noop(reason: str, detail: str = "") -> dict:
    """Log and return an empty dict so the pipeline continues."""
    logger.warning("Enrichment skipped — %s%s", reason, f": {detail}" if detail else "")
    return {}


def q_ipinfo(ip: str, token: str | None) -> dict:
    """Geo + ASN data from ipinfo.io.

    Returns:
        ``{asn, org, country, city}`` or ``{}`` on failure.
    """
    if not token:
        return _noop("no IPINFO_TOKEN")
    try:
        r = httpx.get(
            f"https://ipinfo.io/{ip}",
            params={"token": token},
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        data = r.json()
        # The ASN field may include the org name separated by a space.
        asn_raw = data.get("asn", "") or ""
        return {
            "asn": asn_raw.split(" ", 1)[0] if asn_raw else "",
            "org": data.get("org", ""),
            "country": data.get("country", ""),
            "city": data.get("city", ""),
        }
    except Exception as exc:
        return _noop("ipinfo error", str(exc))


def q_abuseipdb(ip: str, key: str | None) -> dict:
    """AbuseIPDB reputation check.

    Returns:
        ``{abuse_score, country_code}`` or ``{}`` on failure.
    """
    if not key:
        return _noop("no ABUSEIPDB_KEY")
    try:
        r = httpx.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"},
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        data = r.json().get("data", {})
        return {
            "abuse_score": data.get("abuseConfidenceScore", ""),
            "country_code": data.get("countryCode", ""),
        }
    except Exception as exc:
        return _noop("abuseipdb error", str(exc))


def q_greynoise(ip: str, key: str | None) -> dict:
    """GreyNoise community/RIOT classification.

    Returns:
        ``{classification, noise}`` or ``{}`` on failure. A 404 means the IP
        was **not observed** by GreyNoise — a meaningful result, not an error.
    """
    if not key:
        return _noop("no GREYNOISE_KEY")
    try:
        r = httpx.get(
            f"https://api.greynoise.io/v3/community/{ip}",
            headers={"key": key, "Accept": "application/json"},
            timeout=TIMEOUT,
        )
        if r.status_code == 404:
            return {"classification": "not_observed", "noise": False}
        r.raise_for_status()
        data = r.json()
        return {
            "classification": data.get("classification", ""),
            "noise": data.get("noise", False),
        }
    except Exception as exc:
        return _noop("greynoise error", str(exc))


def q_alienvault(ip: str, key: str | None) -> dict:
    """AlienVault OTX (Open Threat Exchange) IP reputation — free API.

    Returns:
        ``{pulses, reputation, flagged}`` or ``{}`` on failure. ``pulses`` is the
        number of community threat reports referencing the IP; a non-zero count
        (``flagged=True``) indicates it appears in threat-intel feeds.
    """
    if not key:
        return _noop("no ALIENVAULT_KEY")
    try:
        r = httpx.get(
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            headers={"X-OTX-API-KEY": key},
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        data = r.json()
        pinfo = data.get("pulse_info", {}) or {}
        count = pinfo.get("count", 0) or 0
        return {
            "pulses": count,
            "reputation": data.get("reputation", 0),
            "flagged": bool(count),
        }
    except Exception as exc:
        return _noop("alienvault error", str(exc))


def q_virustotal(ip: str, key: str | None) -> dict:
    """VirusTotal IP address report.

    Returns:
        ``{malicious, reputation}`` or ``{}`` on failure.
    """
    if not key:
        return _noop("no VT_API_KEY")
    try:
        r = httpx.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": key, "Accept": "application/json"},
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        attrs = r.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "malicious": stats.get("malicious", 0),
            "reputation": attrs.get("reputation", 0),
        }
    except Exception as exc:
        return _noop("virustotal error", str(exc))


def q_shodan(ip: str, key: str | None) -> dict:
    """Shodan host information.

    Returns:
        ``{ports, tags}`` or ``{}`` on failure.
    """
    if not key:
        return _noop("no SHODAN_KEY")
    try:
        r = httpx.get(
            f"https://api.shodan.io/shodan/host/{ip}",
            params={"key": key},
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        data = r.json()
        return {
            "ports": data.get("ports", []),
            "tags": data.get("tags", []),
        }
    except Exception as exc:
        return _noop("shodan error", str(exc))


#: Ordered list of all enrichment sources for batch queries.
SOURCES = [
    ("ipinfo", q_ipinfo),
    ("abuseipdb", q_abuseipdb),
    ("greynoise", q_greynoise),
    ("virustotal", q_virustotal),
    ("alienvault", q_alienvault),
    ("shodan", q_shodan),
]

#: Environment variable names each source reads.
SOURCE_KEYS = {
    "ipinfo": "IPINFO_TOKEN",
    "abuseipdb": "ABUSEIPDB_KEY",
    "greynoise": "GREYNOISE_KEY",
    "virustotal": "VT_API_KEY",
    "alienvault": "ALIENVAULT_KEY",
    "shodan": "SHODAN_KEY",
}


# ---------------------------------------------------------------------------
# Cached enricher
# ---------------------------------------------------------------------------

class CachedEnricher:
    """Query enrichment APIs with a JSON-on-disk cache per IP.

    Cache misses hit all configured sources concurrently and persist the
    combined result.  Cache hits return instantly with zero network I/O.
    """

    def __init__(self, cache_dir: str | Path = "evidence/enrichment") -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def enrich(self, ip: str) -> dict:
        """Return cached or freshly-queried enrichment data for *ip*.

        Returns a dict with keys ``ip``, ``ipinfo``, ``abuseipdb``,
        ``greynoise``, ``virustotal``, ``shodan``.
        """
        cache_path = self.cache_dir / f"{ip}.json"
        if cache_path.exists():
            logger.debug("Cache hit for %s", ip)
            return json.loads(cache_path.read_text(encoding="utf-8"))

        logger.info("Cache miss — enriching %s", ip)
        result: dict = {"ip": ip}
        for name, func in SOURCES:
            env_var = SOURCE_KEYS[name]
            key = os.environ.get(env_var)
            result[name] = func(ip, key)

        cache_path.write_text(
            json.dumps(result, indent=2, default=str),
            encoding="utf-8",
        )
        return result

    def enrich_many(
        self, ips: list[str], out_csv: str | Path | None = None
    ) -> pl.DataFrame:
        """Enrich a list of IPs and return a Polars DataFrame.

        Each row is source-keyed: the ``ipinfo`` column holds a struct
        with the ipinfo fields, and so on for every source.

        Args:
            ips: IP addresses to enrich.
            out_csv: If given, also write the consolidated DataFrame as CSV.

        Returns:
            DataFrame with one row per IP and columns
            ``ip``, ``ipinfo``, ``abuseipdb``, ``greynoise``, ``virustotal``, ``shodan``.
        """
        rows = [self.enrich(ip) for ip in ips]

        # Build one struct column per source so the DataFrame is tidy.
        expanded: dict[str, list] = {"ip": []}
        for name, _func in SOURCES:
            expanded[name] = []

        for row in rows:
            expanded["ip"].append(row["ip"])
            for name, _func in SOURCES:
                expanded[name].append(row.get(name, {}))

        df = pl.DataFrame(expanded)

        if out_csv:
            out_csv = Path(out_csv)
            out_csv.parent.mkdir(parents=True, exist_ok=True)
            # Flatten structs for CSV readability
            flat_rows = []
            for row in rows:
                flat: dict[str, object] = {"ip": row["ip"]}
                for name, _func in SOURCES:
                    src = row.get(name, {})
                    for k, v in src.items():
                        flat[f"{name}_{k}"] = v
                flat_rows.append(flat)
            pl.DataFrame(flat_rows).write_csv(out_csv)
            logger.info("Consolidated enrichment CSV written to %s", out_csv)

        return df
