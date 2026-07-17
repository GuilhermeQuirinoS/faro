"""Unit tests for faro.forensics.enrich — all network calls mocked."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import polars as pl
import pytest

from faro.forensics.enrich import (
    SOURCES,
    CachedEnricher,
    q_abuseipdb,
    q_alienvault,
    q_greynoise,
    q_ipinfo,
    q_shodan,
    q_virustotal,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fake_response(json_data: dict, status_code: int = 200) -> MagicMock:
    """Build a mock httpx response."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_data
    resp.raise_for_status = MagicMock()
    if status_code >= 400:
        resp.raise_for_status.side_effect = Exception(f"HTTP {status_code}")
    return resp


# ---------------------------------------------------------------------------
# q_ipinfo
# ---------------------------------------------------------------------------

class TestQIpinfo:
    def test_ok_response(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.return_value = _fake_response({
                "ip": "8.8.8.8",
                "asn": "AS15169 Google LLC",
                "org": "Google LLC",
                "country": "US",
                "city": "Mountain View",
            })
            result = q_ipinfo("8.8.8.8", "fake-token")
            assert result["asn"] == "AS15169"
            assert result["org"] == "Google LLC"
            assert result["country"] == "US"
            assert result["city"] == "Mountain View"

    def test_missing_key_returns_empty(self) -> None:
        result = q_ipinfo("8.8.8.8", None)
        assert result == {}

    def test_http_error_returns_empty(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.return_value = _fake_response({}, 429)
            result = q_ipinfo("8.8.8.8", "token")
            assert result == {}

    def test_network_error_returns_empty(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.side_effect = Exception("Connection refused")
            result = q_ipinfo("8.8.8.8", "token")
            assert result == {}

    def test_missing_asn_field(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.return_value = _fake_response({"country": "BR"})
            result = q_ipinfo("1.2.3.4", "token")
            assert result["asn"] == ""
            assert result["country"] == "BR"


# ---------------------------------------------------------------------------
# q_abuseipdb
# ---------------------------------------------------------------------------

class TestQAbuseIpdb:
    def test_ok_response(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.return_value = _fake_response({
                "data": {
                    "abuseConfidenceScore": 95,
                    "countryCode": "AR",
                },
            })
            result = q_abuseipdb("181.88.192.16", "key")
            assert result["abuse_score"] == 95
            assert result["country_code"] == "AR"

    def test_missing_key(self) -> None:
        assert q_abuseipdb("1.2.3.4", None) == {}

    def test_http_error(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.return_value = _fake_response({}, 403)
            assert q_abuseipdb("1.2.3.4", "key") == {}


class TestQAlienVault:
    def test_ok_flagged(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.return_value = _fake_response({
                "pulse_info": {"count": 3},
                "reputation": 0,
            })
            r = q_alienvault("73.130.229.200", "key")
            assert r["pulses"] == 3
            assert r["flagged"] is True

    def test_missing_key(self) -> None:
        assert q_alienvault("1.2.3.4", None) == {}


class TestQGreyNoise404:
    def test_404_is_not_observed(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.return_value = _fake_response({}, 404)
            r = q_greynoise("1.2.3.4", "key")
            assert r == {"classification": "not_observed", "noise": False}


# ---------------------------------------------------------------------------
# q_greynoise
# ---------------------------------------------------------------------------

class TestQGreyNoise:
    def test_ok_response(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.return_value = _fake_response({
                "classification": "malicious",
                "noise": True,
            })
            result = q_greynoise("73.130.229.200", "key")
            assert result["classification"] == "malicious"
            assert result["noise"] is True

    def test_missing_key(self) -> None:
        assert q_greynoise("1.2.3.4", None) == {}


# ---------------------------------------------------------------------------
# q_virustotal
# ---------------------------------------------------------------------------

class TestQVirustotal:
    def test_ok_response(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.return_value = _fake_response({
                "data": {
                    "attributes": {
                        "reputation": -5,
                        "last_analysis_stats": {"malicious": 3},
                    },
                },
            })
            result = q_virustotal("10.0.0.1", "key")
            assert result["malicious"] == 3
            assert result["reputation"] == -5

    def test_missing_key(self) -> None:
        assert q_virustotal("1.2.3.4", None) == {}


# ---------------------------------------------------------------------------
# q_shodan
# ---------------------------------------------------------------------------

class TestQShodan:
    def test_ok_response(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.return_value = _fake_response({
                "ports": [80, 443, 8080],
                "tags": ["vpn", "proxy"],
            })
            result = q_shodan("204.210.158.207", "key")
            assert result["ports"] == [80, 443, 8080]
            assert result["tags"] == ["vpn", "proxy"]

    def test_missing_key(self) -> None:
        assert q_shodan("1.2.3.4", None) == {}

    def test_empty_response(self) -> None:
        with patch("faro.forensics.enrich.httpx.get") as mock_get:
            mock_get.return_value = _fake_response({})
            result = q_shodan("1.2.3.4", "key")
            assert result["ports"] == []
            assert result["tags"] == []


# ---------------------------------------------------------------------------
# CachedEnricher — with all sources mocked
# ---------------------------------------------------------------------------

class TestCachedEnricher:
    """Integration-style tests for the CachedEnricher class."""

    @pytest.fixture(autouse=True)
    def _patch_httpx(self) -> None:
        """Globally mock all httpx.get calls for these tests."""
        pass  # patched per test

    def _patch_all_sources(self) -> MagicMock:
        """Patch httpx.get with a single mock that serves all sources."""
        def side_effect(url, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            resp.raise_for_status = MagicMock()
            if "ipinfo.io" in url:
                resp.json.return_value = {
                    "asn": "AS15169 Google LLC",
                    "org": "Google LLC",
                    "country": "US",
                    "city": "Mountain View",
                }
            elif "abuseipdb.com" in url:
                resp.json.return_value = {
                    "data": {"abuseConfidenceScore": 0, "countryCode": "US"},
                }
            elif "greynoise.io" in url:
                resp.json.return_value = {"classification": "benign", "noise": False}
            elif "virustotal.com" in url:
                resp.json.return_value = {
                    "data": {
                        "attributes": {
                            "reputation": 0,
                            "last_analysis_stats": {"malicious": 0},
                        },
                    },
                }
            elif "shodan.io" in url:
                resp.json.return_value = {"ports": [443], "tags": []}
            return resp

        patcher = patch("faro.forensics.enrich.httpx.get", side_effect=side_effect)
        return patcher

    def test_enrich_populates_all_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            enricher = CachedEnricher(cache_dir=tmp)
            with patch.dict("os.environ", {
                "IPINFO_TOKEN": "t1",
                "ABUSEIPDB_KEY": "t2",
                "GREYNOISE_KEY": "t3",
                "VT_API_KEY": "t4",
                "SHODAN_KEY": "t5",
            }):
                with self._patch_all_sources():
                    result = enricher.enrich("8.8.8.8")

            assert result["ip"] == "8.8.8.8"
            assert result["ipinfo"]["country"] == "US"
            assert result["abuseipdb"]["abuse_score"] == 0
            assert result["greynoise"]["classification"] == "benign"
            assert result["virustotal"]["malicious"] == 0
            assert result["shodan"]["ports"] == [443]

    def test_cache_hit_avoids_network(self) -> None:
        """Second call must read from disk, never calling httpx."""
        with tempfile.TemporaryDirectory() as tmp:
            enricher = CachedEnricher(cache_dir=tmp)

            # Pre-populate cache manually
            cache_path = Path(tmp) / "8.8.8.8.json"
            canned = {"ip": "8.8.8.8", "ipinfo": {"country": "CACHED"}}
            cache_path.write_text(json.dumps(canned))

            # Second call must not call httpx at all
            with patch("faro.forensics.enrich.httpx.get") as mock_get:
                result = enricher.enrich("8.8.8.8")
                mock_get.assert_not_called()

            assert result["ipinfo"]["country"] == "CACHED"

    def test_no_keys_does_not_crash(self) -> None:
        """With no API keys set, enrich must still return a valid dict."""
        with tempfile.TemporaryDirectory() as tmp:
            enricher = CachedEnricher(cache_dir=tmp)
            with patch.dict("os.environ", {}, clear=True):
                result = enricher.enrich("10.0.0.1")

            assert result["ip"] == "10.0.0.1"
            # Every source must have contributed an empty dict
            for name, _func in SOURCES:
                assert result[name] == {}, f"{name} should be empty dict"

    def test_cache_file_written_after_enrich(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            enricher = CachedEnricher(cache_dir=tmp)
            with patch.dict("os.environ", {
                "IPINFO_TOKEN": "t1",
                "ABUSEIPDB_KEY": "t2",
                "GREYNOISE_KEY": "t3",
                "VT_API_KEY": "t4",
                "SHODAN_KEY": "t5",
            }):
                with self._patch_all_sources():
                    enricher.enrich("8.8.8.8")

            cache = Path(tmp) / "8.8.8.8.json"
            assert cache.exists()
            data = json.loads(cache.read_text())
            assert data["ip"] == "8.8.8.8"

    def test_enrich_many_returns_dataframe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            enricher = CachedEnricher(cache_dir=tmp)

            # Pre-populate caches
            for ip in ["1.1.1.1", "2.2.2.2"]:
                cache = Path(tmp) / f"{ip}.json"
                cache.write_text(json.dumps({
                    "ip": ip,
                    "ipinfo": {"country": "XX"},
                    "abuseipdb": {},
                    "greynoise": {},
                    "virustotal": {},
                    "shodan": {},
                }))

            df = enricher.enrich_many(["1.1.1.1", "2.2.2.2"])
            assert isinstance(df, pl.DataFrame)
            assert len(df) == 2
            assert df["ip"].to_list() == ["1.1.1.1", "2.2.2.2"]

    def test_enrich_many_writes_csv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            enricher = CachedEnricher(cache_dir=tmp)

            cache = Path(tmp) / "1.1.1.1.json"
            cache.write_text(json.dumps({
                "ip": "1.1.1.1",
                "ipinfo": {"country": "BR"},
                "abuseipdb": {},
                "greynoise": {},
                "virustotal": {},
                "shodan": {},
            }))

            csv_path = Path(tmp) / "results.csv"
            enricher.enrich_many(["1.1.1.1"], out_csv=csv_path)
            assert csv_path.exists()

    def test_source_ordering(self) -> None:
        """SOURCES constant must be in the expected order."""
        names = [s[0] for s in SOURCES]
        assert names == ["ipinfo", "abuseipdb", "greynoise", "virustotal", "alienvault", "shodan"]
