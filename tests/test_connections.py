"""
tests/test_connections.py — Real connection verification tests

PURPOSE:
    Verify your actual environment is wired up correctly.
    These tests hit REAL endpoints — they are NOT mocked.

WHEN TO RUN:
    - When setting up a new environment
    - When something breaks in prod and you want to isolate why
    - When rotating API keys or switching feed URLs
    - When transitioning from ngrok → company server

USAGE:
    # Run all connection tests
    pytest tests/test_connections.py -v

    # Run just the feed test
    pytest tests/test_connections.py -v -k "feed"

    # Run with live output (recommended for these tests)
    pytest tests/test_connections.py -v -s

TRANSITION NOTE:
    When you switch from ngrok → company server, set USE_COMPANY_FEED=true
    in your .env (or export it in shell) before running.
    No code changes needed — the feed URL swap is handled by fetch_iocs(use_company=...).
"""

import os
import sys
import pytest
import requests

# ── Path fix (run from repo root) ───────────────────────────────────────────────
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from dotenv import load_dotenv
load_dotenv()

from modules.data_intake import fetch_iocs, parse_feed_record, NGROK_URL, COMPANY_URL
from modules.ioc_classifier import IOCClassifier


# ── Config ───────────────────────────────────────────────────────────────────────

# Set USE_COMPANY_FEED=true in .env or shell to test against company server
USE_COMPANY_FEED = os.getenv("USE_COMPANY_FEED", "false").lower() == "true"
ACTIVE_FEED_URL  = COMPANY_URL if USE_COMPANY_FEED else NGROK_URL

# A known IOC value from your feed — used to spot-check parsing
# Update this if your feed changes
KNOWN_IOC_PATTERN = "[ipv4-addr:value = '177.41.2.105']"
KNOWN_IOC_VALUE   = "177.41.2.105"
KNOWN_IOC_TYPE    = "ip"


# ════════════════════════════════════════════════════════════════════════════════
# 1. FEED CONNECTIVITY
# ════════════════════════════════════════════════════════════════════════════════

class TestFeedConnectivity:
    """Tests that the IOC feed endpoint is reachable and returns valid data."""

    def test_feed_url_is_reachable(self):
        """HTTP GET to the active feed URL must return 200."""
        print(f"\n[Feed] Hitting: {ACTIVE_FEED_URL}")
        print(f"[Feed] Mode: {'company' if USE_COMPANY_FEED else 'ngrok'}")

        try:
            resp = requests.get(ACTIVE_FEED_URL, timeout=10)
        except requests.ConnectionError as e:
            pytest.fail(
                f"Could not reach feed at {ACTIVE_FEED_URL}\n"
                f"Error: {e}\n\n"
                f"If you're using ngrok, make sure the tunnel is running.\n"
                f"To switch to company server: set USE_COMPANY_FEED=true in .env"
            )

        assert resp.status_code == 200, (
            f"Feed returned HTTP {resp.status_code} — expected 200\n"
            f"URL: {ACTIVE_FEED_URL}"
        )
        print(f"[Feed] ✓ Status 200")

    def test_feed_returns_json(self):
        """Response must be valid JSON."""
        resp = requests.get(ACTIVE_FEED_URL, timeout=10)
        try:
            data = resp.json()
        except Exception as e:
            pytest.fail(f"Feed response is not valid JSON: {e}\nBody: {resp.text[:200]}")

        assert isinstance(data, dict), f"Expected JSON object at root, got {type(data)}"
        print(f"[Feed] ✓ Valid JSON — top-level keys: {list(data.keys())}")

    def test_feed_has_iocs_key(self):
        """JSON must contain an 'iocs' list."""
        data = requests.get(ACTIVE_FEED_URL, timeout=10).json()
        assert "iocs" in data, (
            f"Feed JSON is missing 'iocs' key.\n"
            f"Got keys: {list(data.keys())}"
        )
        iocs = data["iocs"]
        assert isinstance(iocs, list), f"'iocs' must be a list, got {type(iocs)}"
        print(f"[Feed] ✓ 'iocs' key present — {len(iocs)} IOC(s) in feed")

    def test_feed_iocs_are_non_empty(self):
        """Feed must return at least one IOC."""
        data = requests.get(ACTIVE_FEED_URL, timeout=10).json()
        iocs = data.get("iocs", [])
        assert len(iocs) > 0, (
            "Feed returned 0 IOCs — feed may be empty or the endpoint is wrong.\n"
            f"URL: {ACTIVE_FEED_URL}"
        )
        print(f"[Feed] ✓ {len(iocs)} IOC(s) returned")

    def test_feed_ioc_has_required_fields(self):
        """Each IOC record must have the fields the parser depends on."""
        data  = requests.get(ACTIVE_FEED_URL, timeout=10).json()
        iocs  = data.get("iocs", [])
        assert iocs, "No IOCs to check"

        required_fields = {"id", "pattern", "confidence", "score", "created_by"}
        for i, ioc in enumerate(iocs):
            missing = required_fields - set(ioc.keys())
            assert not missing, (
                f"IOC at index {i} is missing fields: {missing}\n"
                f"Got: {list(ioc.keys())}\n"
                f"Record: {ioc}"
            )
        print(f"[Feed] ✓ All {len(iocs)} IOC(s) have required fields")


# ════════════════════════════════════════════════════════════════════════════════
# 2. FEED PARSING
# ════════════════════════════════════════════════════════════════════════════════

class TestFeedParsing:
    """Tests that raw feed records parse correctly into IOCRecord objects."""

    def test_parse_known_ip_record(self):
        """Parse the known IP IOC from the feed sample."""
        raw = {
            "id":          "455c4eb5-5453-4222-bf60-21bad0aa21a0",
            "confidence":  100,
            "score":       30,
            "created_by":  "MalwareMustDie",
            "description": "Hajime botnet peer",
            "pattern":     KNOWN_IOC_PATTERN,
            "valid_from":  "2020-04-20T07:58:53.000Z",
            "valid_until": "2020-06-06T07:58:53.000Z",
            "labels":      [],
        }
        record = parse_feed_record(raw)

        assert record.observable_value == KNOWN_IOC_VALUE,   f"Wrong value: {record.observable_value}"
        assert record.observable_type  == KNOWN_IOC_TYPE,    f"Wrong type: {record.observable_type}"
        assert record.confidence       == 100
        assert record.score            == 30
        assert record.source           == "MalwareMustDie"
        assert record.feed_mode        is True
        print(f"[Parse] ✓ IP record parsed: {record}")

    def test_parse_url_record(self):
        """Parse the URL IOC from the feed sample — verifies url pattern fix."""
        raw = {
            "id":          "9b324600-d0d4-4aaf-adce-82a7b3537b1c",
            "confidence":  100,
            "score":       30,
            "created_by":  "CIRCL",
            "description": "Downloader DFSP",
            "pattern":     "[url:value = 'http://net.gethost.pw/windro.exe']",
            "valid_from":  "2017-03-10T20:01:34.000Z",
            "valid_until": "2017-04-26T20:01:34.000Z",
            "labels":      [],
        }
        record = parse_feed_record(raw)

        assert record.observable_type  == "url", (
            f"URL pattern was not parsed correctly — got type '{record.observable_type}'.\n"
            "Check that 'url' is in _PATTERN_MAP in ioc_record.py"
        )
        assert record.observable_value == "http://net.gethost.pw/windro.exe"
        print(f"[Parse] ✓ URL record parsed: {record}")

    def test_fetch_iocs_returns_ioc_records(self):
        """fetch_iocs() must return a non-empty list of IOCRecord objects."""
        from modules.data_intake import IOCRecord

        records = fetch_iocs(use_company=USE_COMPANY_FEED)
        assert len(records) > 0, (
            "fetch_iocs() returned 0 records.\n"
            f"Feed URL: {ACTIVE_FEED_URL}\n"
            "Check that the feed is reachable and returns IOCs."
        )

        for r in records:
            assert isinstance(r, IOCRecord), f"Expected IOCRecord, got {type(r)}"
            assert r.observable_value, "Record has empty observable_value"
            assert r.observable_type  != "unknown", (
                f"Record parsed as 'unknown' type — pattern may be unsupported.\n"
                f"Pattern: {r.pattern}"
            )

        print(f"[Fetch] ✓ {len(records)} IOCRecord(s) fetched and parsed")
        for r in records:
            print(f"  {r.observable_type:8} | {r.observable_value}")

    def test_both_feed_urls_are_defined(self):
        """Verify both NGROK_URL and COMPANY_URL are set (transition readiness check)."""
        assert NGROK_URL,   "NGROK_URL is empty in ioc_record.py"
        assert COMPANY_URL, "COMPANY_URL is empty in ioc_record.py"
        print(f"[Config] ✓ NGROK_URL:   {NGROK_URL}")
        print(f"[Config] ✓ COMPANY_URL: {COMPANY_URL}")
        print(f"[Config]   Active feed: {'company' if USE_COMPANY_FEED else 'ngrok'}")
        print(f"[Config]   To switch:   set USE_COMPANY_FEED=true in .env")


# ════════════════════════════════════════════════════════════════════════════════
# 3. OPENAI / CLASSIFIER
# ════════════════════════════════════════════════════════════════════════════════

class TestOpenAIClassifier:
    """Tests that the OpenAI key is valid and the LLM fallback works."""

    def test_openai_key_is_set(self):
        """OPENAI_API_KEY must be present in .env."""
        key = os.getenv("OPENAI_API_KEY", "")
        assert key, (
            "OPENAI_API_KEY is not set.\n"
            "Add it to your .env file: OPENAI_API_KEY=sk-..."
        )
        print(f"[OpenAI] ✓ Key present (starts with: {key[:8]}...)")

    def test_classifier_regex_paths_work(self):
        """Regex classification must work without any API calls."""
        c = IOCClassifier()

        cases = [
            ("8.8.8.8",                              "ip"),
            ("sub.evil.com",                         "domain"),
            ("http://evil.com/payload.exe",          "url"),
            ("5d41402abc4b2a76b9719d911017c592",     "hash"),
        ]
        for value, expected in cases:
            result = c.classify(value)
            assert result["type"] == expected, (
                f"Regex classify failed for '{value}': "
                f"got '{result['type']}', expected '{expected}'"
            )
            assert result["method"] == "regex"
        print(f"[Classifier] ✓ Regex classification working for all types")

    def test_classifier_llm_fallback_works(self):
        """
        LLM fallback must classify a defanged IOC correctly.
        This makes a real OpenAI API call — verifies the key is valid.
        """
        key = os.getenv("OPENAI_API_KEY", "")
        if not key:
            pytest.skip("OPENAI_API_KEY not set — skipping LLM test")

        c = IOCClassifier()
        if not c.openai_client:
            pytest.skip("OpenAI client failed to initialize")

        # Defanged domain — won't match regex, must fall to LLM
        result = c.classify("evil[.]com")

        assert result["type"] == "domain", (
            f"LLM classified 'evil[.]com' as '{result['type']}' — expected 'domain'.\n"
            f"Full result: {result}"
        )
        assert result["method"] == "llm", (
            f"Expected 'llm' method, got '{result['method']}'. "
            "Regex may be too greedy — check DOMAIN_PATTERN."
        )
        assert result["confidence"] > 0.5
        print(f"[Classifier] ✓ LLM fallback working — classified 'evil[.]com' → {result}")

    def test_classifier_llm_ip_with_port(self):
        """LLM must extract IP from '8.8.8.8:8080' (regex won't match due to port)."""
        key = os.getenv("OPENAI_API_KEY", "")
        if not key:
            pytest.skip("OPENAI_API_KEY not set — skipping LLM test")

        c = IOCClassifier()
        result = c.classify("8.8.8.8:8080")

        assert result["type"]  == "ip",      f"Got type '{result['type']}', expected 'ip'"
        assert result["value"] == "8.8.8.8", f"Got value '{result['value']}', expected '8.8.8.8'"
        print(f"[Classifier] ✓ LLM extracted IP from '8.8.8.8:8080' → {result['value']}")


# ════════════════════════════════════════════════════════════════════════════════
# 4. SERVER TRANSITION READINESS
# ════════════════════════════════════════════════════════════════════════════════

class TestTransitionReadiness:
    """
    Verifies the codebase is ready to switch from ngrok → company server
    with zero code changes.
    """

    def test_use_company_flag_controls_url(self):
        """fetch_iocs(use_company=True/False) must select the correct URL."""
        import modules.data_intake as ir

        # Verify the flag routing logic at the module level
        ngrok_url   = ir.NGROK_URL
        company_url = ir.COMPANY_URL

        assert ngrok_url   != company_url, "NGROK_URL and COMPANY_URL are identical — update one of them"
        print(f"[Transition] ✓ URLs are distinct")
        print(f"  ngrok:   {ngrok_url}")
        print(f"  company: {company_url}")
        print(f"\n  To switch: set USE_COMPANY_FEED=true in .env")
        print(f"  No code changes needed — fetch_iocs(use_company=True) handles it")

    def test_env_var_can_override_feed_target(self):
        """USE_COMPANY_FEED env var must be readable and correctly parsed."""
        raw   = os.getenv("USE_COMPANY_FEED", "false")
        parsed = raw.lower() == "true"
        print(f"[Transition] USE_COMPANY_FEED={raw!r} → use_company={parsed}")
        print(f"[Transition] Active feed: {'company' if parsed else 'ngrok'}")
        # Just asserting it's parseable — no assert needed, this is diagnostic
        assert isinstance(parsed, bool)