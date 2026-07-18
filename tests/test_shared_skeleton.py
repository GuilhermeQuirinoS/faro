"""Tests for detectors/_shared/ primitives — verify extraction preserved behaviour."""

from faro.forensics.detectors._shared.automation import (
    TOOL_USER_AGENTS, SUCCESS_CODES, TOOL_UA_PATTERN, TEST_TOKEN_PATTERN, _is_tool_ua,
)
from faro.forensics.detectors._shared.scoring import _robust_z, anomaly_score
from faro.forensics.detectors._shared.clustering import _UnionFind, _letter


class TestSharedAutomation:
    def test_tool_user_agents_is_set(self):
        assert isinstance(TOOL_USER_AGENTS, set)
        assert "crawler4j" in TOOL_USER_AGENTS
        assert "Scrapy/2.3.0 (+https://scrapy.org)" in TOOL_USER_AGENTS
        assert "wget" in TOOL_USER_AGENTS
        assert "PostmanRuntime/7.25.0" in TOOL_USER_AGENTS

    def test_success_codes(self):
        assert SUCCESS_CODES == {"200", "201", "202", "304"}

    def test_tool_ua_pattern_matches_known(self):
        assert TOOL_UA_PATTERN.search("crawler4j")
        assert TOOL_UA_PATTERN.search("Scrapy/2.3.0")
        assert TOOL_UA_PATTERN.search("wget")
        assert TOOL_UA_PATTERN.search("PostmanRuntime/7.25.0")

    def test_tool_ua_pattern_does_not_match_browsers(self):
        assert not TOOL_UA_PATTERN.search("Mozilla/5.0 Firefox/120")
        assert not TOOL_UA_PATTERN.search("Chrome/120.0.0.0 Safari/537.36")

    def test_test_token_pattern(self):
        assert TEST_TOKEN_PATTERN.search("TEST-ID-something")
        assert TEST_TOKEN_PATTERN.search("dev-token")
        assert TEST_TOKEN_PATTERN.search("websec-test")
        assert not TEST_TOKEN_PATTERN.search("normal-user-token")

    def test_is_tool_ua_expr(self):
        import polars as pl
        df = pl.DataFrame({
            "http_user_agent": ["crawler4j", "Mozilla/5.0", None]
        })
        result = df.with_columns(is_tool=_is_tool_ua()).select("is_tool")
        assert result["is_tool"].to_list() == [True, False, False]


class TestSharedScoring:
    def test_robust_z_identical_values(self):
        import polars as pl
        s = pl.Series([5.0, 5.0, 5.0])
        z = _robust_z(s)
        assert all(abs(v) < 0.001 for v in z.to_list())

    def test_robust_z_outlier(self):
        import polars as pl
        s = pl.Series([1.0, 1.0, 1.0, 10.0])
        z = _robust_z(s)
        vals = z.to_list()
        assert vals[3] > vals[0]


class TestSharedClustering:
    def test_union_find_basic(self):
        uf = _UnionFind(["a", "b", "c"])
        uf.union("a", "b")
        assert uf.find("a") == uf.find("b")
        assert uf.find("a") != uf.find("c")

    def test_letter(self):
        assert _letter(0) == "A"
        assert _letter(1) == "B"
        assert _letter(25) == "Z"
        assert _letter(26) == "AA"
        assert _letter(27) == "AB"
        assert _letter(51) == "AZ"
        assert _letter(52) == "BA"
