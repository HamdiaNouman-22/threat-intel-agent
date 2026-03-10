"""
tests/test_integration_live.py — Live end-to-end integration tests

Uses REAL credentials from .env — no mocks.

What this tests (in execution order):
  1.  Feed connectivity      — can we reach the ngrok/company feed?
  2.  Feed parsing           — do real records parse to correct types/values?
  3.  STIX pattern coverage  — compound patterns, IPv6, text, hostname, filename
  4.  Classifier             — known IOC values classified correctly without LLM
  5.  OpenCTI enricher       — does it connect / fail gracefully?
  6.  Gap detection          — gaps flagged correctly on real (empty) records
  7.  Web enricher stub      — stub fires and marks records correctly
  8.  Aggregation            — real records produce valid coverage summary
  9.  Full pipeline (manual) — run_pipeline() on hand-picked known-good IOCs
  10. Full pipeline (batch)  — run_batch() on live feed, spot-check results
  11. Report generation      — report string is well-formed

Run:
    cd /path/to/ioc_pipeline
    python tests/test_integration_live.py

Output: PASS / FAIL per test + final summary.
No pytest required. Exit code 0 = all pass, 1 = any failure.
"""

import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

# ── Imports (will surface ImportError early if something is broken) ─────────────
from modules.data_intake    import IOCRecord, parse_feed_record, fetch_iocs, _parse_stix_pattern
from modules.ioc_classifier import IOCClassifier
from modules.opencti_enricher import OpenCTIEnricher
from modules.gap_detection  import run_gap_detection
from modules.web_enricher   import WebEnricher
from modules.aggregation_node import aggregate_records
from pipeline.graph import run_pipeline, run_batch


# ═══════════════════════════════════════════════════════════════════════════════
# Test harness
# ═══════════════════════════════════════════════════════════════════════════════

results = []

def check(name: str, condition: bool, detail: str = "") -> bool:
    status = "✅" if condition else "❌"
    msg = f"  {status} {name}"
    if detail:
        msg += f"  [{detail}]"
    print(msg)
    results.append((name, condition))
    return condition

def section(title: str):
    print(f"\n{'─'*65}")
    print(f"  {title}")
    print(f"{'─'*65}")

def warn(msg: str):
    print(f"  ⚠️  {msg}")


# ═══════════════════════════════════════════════════════════════════════════════
# 1. Feed connectivity
# ═══════════════════════════════════════════════════════════════════════════════

def test_feed_connectivity():
    section("1. Feed Connectivity")

    records = fetch_iocs(use_company=False)
    feed_ok = check("Feed returns at least 1 record",        len(records) > 0,
                    f"got {len(records)}")

    if not feed_ok:
        warn("Feed unreachable — all downstream feed tests will be skipped")
        return []

    check("Feed returns 10+ records (healthy batch)",        len(records) >= 10,
          f"{len(records)} records")
    check("All records are IOCRecord instances",             all(isinstance(r, IOCRecord) for r in records))
    check("All records have observable_value set",           all(r.observable_value for r in records))
    check("All records have observable_type set",            all(r.observable_type   for r in records))
    check("All records have feed_mode=True",                 all(r.feed_mode         for r in records))
    check("All records have a source (created_by)",          all(r.source and r.source != "Unknown"
                                                                 for r in records))

    # Type distribution — feed should have at least IPs and at least one other type
    types = [r.observable_type for r in records]
    type_counts = {t: types.count(t) for t in set(types)}
    print(f"\n  Type distribution across {len(records)} records:")
    for t, n in sorted(type_counts.items(), key=lambda x: -x[1]):
        print(f"    {t:12s}: {n}")

    check("Feed contains IP records",     "ip"   in type_counts)
    check("Feed contains multiple types", len(type_counts) >= 2,
          f"{len(type_counts)} distinct types: {list(type_counts.keys())}")

    return records


# ═══════════════════════════════════════════════════════════════════════════════
# 2. Feed parsing — real record field integrity
# ═══════════════════════════════════════════════════════════════════════════════

def test_feed_parsing(records: list):
    section("2. Feed Parsing — Field Integrity")

    if not records:
        warn("No records — skipping")
        return

    # Spot-check the first IP record
    ip_records = [r for r in records if r.observable_type == "ip"]
    if ip_records:
        r = ip_records[0]
        print(f"\n  Spot-checking first IP record: {r.observable_value}")
        check("IP record has confidence field",  isinstance(r.confidence, int))
        check("IP record has score field",       isinstance(r.score, int))
        check("IP record has pattern field",     bool(r.pattern))
        check("IP record has valid_from",        r.valid_from is not None)
        check("IP pattern matches observable",   r.observable_value in r.pattern,
              f"value={r.observable_value!r} pattern={r.pattern!r}")

    # Spot-check labels handling (feed sends null or [])
    null_label_records = [r for r in records if r.labels == [] or r.labels is None]
    check("Labels field is always a list (never None)",
          all(isinstance(r.labels, list) for r in records))

    # Score range sanity
    scores = [r.score for r in records]
    check("All scores are integers",        all(isinstance(s, int) for s in scores))
    check("All scores in 0–100 range",      all(0 <= s <= 100 for s in scores),
          f"min={min(scores)} max={max(scores)}")

    # Confidence range sanity
    confidences = [r.confidence for r in records]
    check("All confidences are integers",   all(isinstance(c, int) for c in confidences))
    check("All confidences in 0–100 range", all(0 <= c <= 100 for c in confidences))


# ═══════════════════════════════════════════════════════════════════════════════
# 3. STIX pattern parser — edge cases seen in real feed data
# ═══════════════════════════════════════════════════════════════════════════════

def test_stix_parser():
    section("3. STIX Pattern Parser — Edge Cases")

    cases = [
        # Basic types
        ("[ipv4-addr:value = '177.41.2.105']",                          "ip",       "177.41.2.105"),
        ("[ipv6-addr:value = '2606:4700:30::6818:6620']",               "ip",       "2606:4700:30::6818:6620"),
        ("[url:value = 'http://net.gethost.pw/windro.exe']",            "url",      "http://net.gethost.pw/windro.exe"),
        ("[domain-name:value = 'evil.example.com']",                    "domain",   "evil.example.com"),
        ("[hostname:value = 'host.evil.example.com']",                  "domain",   "host.evil.example.com"),
        ("[file:hashes.MD5 = 'abc123def456abc123def456abc12312']",       "hash",     "abc123def456abc123def456abc12312"),
        ("[file:hashes.'SHA-256' = '" + "a"*64 + "']",                  "hash",     "a"*64),
        ("[file:hashes.'SHA-1' = '" + "b"*40 + "']",                    "hash",     "b"*40),
        ("[file:name = 'malware.exe']",                                 "filename", "malware.exe"),
        ("[text:value = '56/72']",                                      "text",     "56/72"),
        # Compound pattern — IP wins over text (priority order in _PATTERN_MAP)
        ("[ipv4-addr:value = '181.129.104.139' AND text:value = '449']","ip",       "181.129.104.139"),
        # HTTPS URL
        ("[url:value = 'https://evil.com/path/to/malware.exe']",        "url",      "https://evil.com/path/to/malware.exe"),
    ]

    all_pass = True
    for pattern, expected_type, expected_value in cases:
        got_type, got_value = _parse_stix_pattern(pattern)
        ok = got_type == expected_type and got_value == expected_value
        if not ok:
            all_pass = False
        label = pattern[:55] + "…" if len(pattern) > 55 else pattern
        check(f"Pattern: {label}", ok,
              f"got {got_type}:{got_value!r} expected {expected_type}:{expected_value!r}")

    # Unknown pattern should return "unknown"
    t, v = _parse_stix_pattern("[network-traffic:dst_port = 443]")
    check("Unknown STIX object type → 'unknown'", t == "unknown")


# ═══════════════════════════════════════════════════════════════════════════════
# 4. Classifier — regex path (no LLM call needed)
# ═══════════════════════════════════════════════════════════════════════════════

def test_classifier():
    section("4. IOC Classifier — Regex Path")

    clf = IOCClassifier()
    has_llm = clf.openai_client is not None
    print(f"\n  LLM fallback: {'enabled (OpenAI key found)' if has_llm else 'DISABLED (no OPENAI_API_KEY)'}")

    regex_cases = [
        # value                                    expected_type  expected_method
        ("8.8.8.8",                                "ip",          "regex"),
        ("192.168.1.1",                            "ip",          "regex"),
        ("177.41.2.105",                           "ip",          "regex"),           # real feed IP
        ("45.163.134.198",                         "ip",          "regex"),           # real feed IP
        ("google.com",                             "domain",      "regex"),
        ("sub.evil.com",                           "domain",      "regex"),
        ("a.b.c.deep.subdomain.evil.com",          "domain",      "regex"),
        ("http://net.gethost.pw/windro.exe",       "url",         "regex"),
        ("https://evil.com/path?q=x&y=z",         "url",         "regex"),
        ("5d41402abc4b2a76b9719d911017c592",       "hash",        "regex"),           # md5
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709","hash",       "regex"),           # sha1
        ("a"*64,                                   "hash",        "regex"),           # sha256
    ]

    for value, exp_type, exp_method in regex_cases:
        result = clf.classify(value)
        ok = result["type"] == exp_type and result["method"] == exp_method
        check(f"classify({value[:45]!r})",  ok,
              f"got type={result['type']} method={result['method']}")

    # LLM path — only if key is present
    if has_llm:
        print("\n  LLM fallback cases:")
        llm_cases = [
            ("8.8.8.8:8080",   "ip"),
            ("evil[.]com",     "domain"),
        ]
        for value, exp_type in llm_cases:
            result = clf.classify(value)
            check(f"LLM: classify({value!r})", result["type"] == exp_type,
                  f"got {result['type']} via {result['method']}")
    else:
        warn("Skipping LLM fallback tests — set OPENAI_API_KEY in .env to enable")


# ═══════════════════════════════════════════════════════════════════════════════
# 5. OpenCTI enricher — connection + graceful failure
# ═══════════════════════════════════════════════════════════════════════════════

def test_opencti_enricher():
    section("5. OpenCTI Enricher")

    enricher = OpenCTIEnricher()
    has_client = enricher.client is not None
    print(f"\n  Live pyCTI client: {'connected' if has_client else 'NOT connected (feed-only mode)'}")

    if not has_client:
        warn("OPENCTI_URL/OPENCTI_TOKEN not set or pycti not installed — testing feed-only path")

    # Feed-mode path: pass an IOCRecord directly
    fake_record = parse_feed_record({
        "id": "test-001",
        "name": "177.41.2.105",
        "pattern": "[ipv4-addr:value = '177.41.2.105']",
        "pattern_type": "stix",
        "score": 30,
        "confidence": 100,
        "labels": [],
        "description": "Hajime botnet",
        "created_by": "MalwareMustDie",
        "valid_from": "2020-04-20T07:58:53.000Z",
        "valid_until": "2020-06-06T07:58:53.000Z",
        "created_at": "2026-03-09T06:22:25.706Z",
        "updated_at": "2026-03-09T06:22:25.785Z",
    })

    result = enricher.enrich_ioc(fake_record)
    check("enrich_ioc(IOCRecord) returns an IOCRecord",     isinstance(result, IOCRecord))
    check("Feed source preserved after enrich_ioc",         result.source == "MalwareMustDie",
          f"got source={result.source!r}")
    check("Feed score preserved after enrich_ioc",          result.score == 30,
          f"got score={result.score}")
    check("Feed confidence preserved after enrich_ioc",     result.confidence == 100)
    check("Feed description preserved after enrich_ioc",    "Hajime" in result.description)

    # Empty-record path (manual mode, no client)
    if not has_client:
        result2 = enricher.enrich_ioc("1.2.3.4", "ip")
        check("Manual mode without client returns IOCRecord",  isinstance(result2, IOCRecord))
        check("Manual mode: observable_value set",             result2.observable_value == "1.2.3.4")

    if has_client:
        print("\n  Live OpenCTI enrichment test:")
        result3 = enricher.enrich_ioc("8.8.8.8", "ip")
        check("Live enrich returns IOCRecord",    isinstance(result3, IOCRecord))
        check("Live enrich: has_any_enrichment", result3.has_any_enrichment(),
              "if False, check x_opencti_* field names with enricher.inspect_fields()")


# ═══════════════════════════════════════════════════════════════════════════════
# 6. Gap detection
# ═══════════════════════════════════════════════════════════════════════════════

def test_gap_detection():
    section("6. Gap Detection")

    # Empty IP record — all fields missing → should get 3 gaps, trigger web enrichment
    r = IOCRecord(observable_value="1.2.3.4", observable_type="ip")
    r = run_gap_detection(r)
    check("Empty IP: has gaps",                      len(r.enrichment_gaps) > 0,
          f"gaps={r.enrichment_gaps}")
    check("Empty IP: needs_enrichment=True",         r.needs_enrichment)
    check("Empty IP: web_enrichment_used=True",      r.web_enrichment_used,
          "stub fires on empty IP")
    check("Empty IP: web_enrichment_data populated", bool(r.web_enrichment_data))

    # Fully-enriched IP — no gaps → no web enrichment
    r2 = IOCRecord(observable_value="8.8.8.8", observable_type="ip")
    r2.shodan_data     = {"ports": [80, 443], "asn": "AS15169", "org": "Google LLC",
                          "country": "US", "vulns": [], "services": []}
    r2.virustotal_data = {"total": 80, "malicious": 0, "passive_dns": ["dns.google"],
                          "detection_ratio": "0/80", "last_analysis": "2026-01-01"}
    r2.alienvault_data = {"pulses": [{"id": "abc"}], "malware_families": [], "threat_actors": []}
    r2 = run_gap_detection(r2)
    check("Full IP: no gaps",                        len(r2.enrichment_gaps) == 0,
          f"gaps={r2.enrichment_gaps}")
    check("Full IP: needs_enrichment=False",         not r2.needs_enrichment)
    check("Full IP: web_enrichment_used=False",      not r2.web_enrichment_used)

    # Empty domain
    r3 = IOCRecord(observable_value="evil.com", observable_type="domain")
    r3 = run_gap_detection(r3)
    check("Empty domain: has gaps",                  len(r3.enrichment_gaps) > 0)
    check("Empty domain: web_enrichment_used=True",  r3.web_enrichment_used)

    # Unknown type — should not crash
    r4 = IOCRecord(observable_value="weirdvalue", observable_type="filename")
    r4 = run_gap_detection(r4)
    check("Unknown type: does not crash",            True)
    check("Unknown type: gap set to unsupported",    "unsupported_type" in r4.enrichment_gaps)


# ═══════════════════════════════════════════════════════════════════════════════
# 7. Web enricher stub
# ═══════════════════════════════════════════════════════════════════════════════

def test_web_enricher():
    section("7. Web Enricher Stub")

    we = WebEnricher()

    # IP with actionable gaps
    r = IOCRecord(observable_value="1.2.3.4", observable_type="ip")
    r.enrichment_gaps  = ["no_shodan_ports", "no_vt_data"]
    r.needs_enrichment = True

    check("should_enrich() True for actionable gaps",  we.should_enrich(r))
    r = we.enrich(r)
    check("enrich() sets web_enrichment_used=True",    r.web_enrichment_used)
    check("enrich() populates web_enrichment_data",    bool(r.web_enrichment_data))
    check("web_enrichment_data has 'results' key",     "results" in r.web_enrichment_data)
    check("web_enrichment_data has 'summary' key",     "summary" in r.web_enrichment_data)

    # No gaps — should not enrich
    r2 = IOCRecord(observable_value="8.8.8.8", observable_type="ip")
    r2.enrichment_gaps = []
    check("should_enrich() False with no gaps",        not we.should_enrich(r2))


# ═══════════════════════════════════════════════════════════════════════════════
# 8. Aggregation
# ═══════════════════════════════════════════════════════════════════════════════

def test_aggregation():
    section("8. Aggregation Node")

    # Mix of types
    ip_r = IOCRecord(observable_value="1.2.3.4",  observable_type="ip")
    dn_r = IOCRecord(observable_value="evil.com",  observable_type="domain")
    hs_r = IOCRecord(observable_value="a"*32,      observable_type="hash")
    ur_r = IOCRecord(observable_value="http://x",  observable_type="url")

    # Give the IP partial enrichment so score > 0
    ip_r.shodan_data     = {"ports": [80], "asn": "AS1234", "org": "EvilISP",
                             "country": "XX", "vulns": [], "services": []}
    ip_r.virustotal_data = {"total": 10, "malicious": 8, "passive_dns": [],
                             "detection_ratio": "8/10", "last_analysis": "2026-01"}
    ip_r.web_enrichment_used = True
    ip_r.web_enrichment_data = {"summary": "stub"}

    result = aggregate_records([ip_r, dn_r, hs_r, ur_r])

    check("aggregate_records returns dict",           isinstance(result, dict))
    check("result has aggregation_summary key",       "aggregation_summary" in result)
    check("result has enriched_records key",          "enriched_records" in result)

    summary = result["aggregation_summary"]
    check("total_records = 4",                        summary["total_records"] == 4)
    check("per_ioc has 4 entries",                    len(summary["per_ioc"]) == 4)
    check("records_web_enriched = 1",                 summary["records_web_enriched"] == 1)

    ip_summary = next(x for x in summary["per_ioc"] if x["type"] == "ip")
    check("IP coverage_score > 0 (has shodan+vt)",   ip_summary["coverage_score"] > 0,
          f"score={ip_summary['coverage_score']}")
    check("IP vt_malicious = 8",                      ip_summary["vt_malicious"] == 8)
    check("IP vt_total = 10",                         ip_summary["vt_total"] == 10)
    check("IP web_enrichment_used = True",            ip_summary["web_enrichment_used"])

    domain_summary = next(x for x in summary["per_ioc"] if x["type"] == "domain")
    check("Domain coverage_score = 0.0 (empty)",      domain_summary["coverage_score"] == 0.0)

    url_summary = next(x for x in summary["per_ioc"] if x["type"] == "url")
    check("URL has coverage_score (not always 0)",    "coverage_score" in url_summary,
          f"score={url_summary['coverage_score']}")


# ═══════════════════════════════════════════════════════════════════════════════
# 9. Full pipeline — manual mode (run_pipeline)
# ═══════════════════════════════════════════════════════════════════════════════

def test_full_pipeline_manual():
    section("9. Full Pipeline — Manual Mode (run_pipeline)")

    test_iocs = [
        ("177.41.2.105",                           "ip"),      # real feed IP
        ("net.gethost.pw",                         "domain"),
        ("http://net.gethost.pw/windro.exe",       "url"),
        ("5d41402abc4b2a76b9719d911017c592",       "hash"),
    ]

    for ioc_value, expected_type in test_iocs:
        print(f"\n  Running: {ioc_value!r}")
        t0 = time.time()
        result = run_pipeline(ioc_value)
        elapsed = time.time() - t0

        check(f"[{ioc_value[:30]}] pipeline completes",
              "report" in result)
        check(f"[{ioc_value[:30]}] report is non-empty",
              bool(result.get("report")))
        check(f"[{ioc_value[:30]}] enriched_records present",
              len(result.get("enriched_records", [])) >= 1)

        records = result.get("enriched_records", [])
        if records:
            r = records[0]
            check(f"[{ioc_value[:30]}] IOC type = '{expected_type}'",
                  r.observable_type == expected_type,
                  f"got {r.observable_type!r}")
            check(f"[{ioc_value[:30]}] value preserved in record",
                  ioc_value in r.observable_value or r.observable_value in ioc_value)
            check(f"[{ioc_value[:30]}] enrichment_gaps is a list",
                  isinstance(r.enrichment_gaps, list))

        check(f"[{ioc_value[:30]}] completed in <30s",
              elapsed < 30, f"{elapsed:.1f}s")


# ═══════════════════════════════════════════════════════════════════════════════
# 10. Full pipeline — batch mode (run_batch from live feed)
# ═══════════════════════════════════════════════════════════════════════════════

def test_full_pipeline_batch():
    section("10. Full Pipeline — Batch Mode (run_batch, first 5 IOCs)")

    # Fetch records directly and only run the first 5 to keep the test fast
    records = fetch_iocs(use_company=False)
    if not records:
        warn("Feed unreachable — skipping batch pipeline test")
        return

    sample = records[:5]
    print(f"\n  Running pipeline on {len(sample)} records from live feed...")

    results_batch = []
    for record in sample:
        from pipeline.graph import pipeline
        initial_state = {
            "raw_input":           record.observable_value,
            "ioc_type":            record.observable_type,
            "ioc_value":           record.observable_value,
            "feed_mode":           True,
            "current_record":      record,
            "enriched_records":    [],
            "aggregation_summary": {},
            "report":              "",
        }
        results_batch.append(pipeline.invoke(initial_state))

    check("All 5 batch runs completed",           len(results_batch) == 5)
    check("All 5 have reports",                   all("report" in r for r in results_batch))
    check("All 5 have enriched_records",          all(len(r.get("enriched_records",[])) >= 1
                                                      for r in results_batch))

    # Feed metadata must survive the full pipeline
    for i, (original, result) in enumerate(zip(sample, results_batch)):
        enriched_record = result["enriched_records"][0]
        check(f"Batch[{i}] source preserved: {original.source!r}",
              enriched_record.source == original.source,
              f"got {enriched_record.source!r}")
        check(f"Batch[{i}] score preserved: {original.score}",
              enriched_record.score == original.score,
              f"got {enriched_record.score}")
        check(f"Batch[{i}] confidence preserved: {original.confidence}",
              enriched_record.confidence == original.confidence,
              f"got {enriched_record.confidence}")

    print("\n  Sample batch report preview (first record):")
    first_report = results_batch[0].get("report", "")
    for line in first_report.split("\n")[:8]:
        print(f"    {line}")


# ═══════════════════════════════════════════════════════════════════════════════
# 11. Report generation
# ═══════════════════════════════════════════════════════════════════════════════

def test_report_generation():
    section("11. Report Generation")

    result = run_pipeline("8.8.8.8")
    report = result.get("report", "")

    check("Report is a non-empty string",             isinstance(report, str) and len(report) > 0)
    check("Report has markdown header",               "# IOC Enrichment Report" in report)
    check("Report contains IOC value",                "8.8.8.8" in report)
    check("Report contains 'Source:'",                "Source:" in report)
    check("Report contains 'Coverage:'",              "Coverage:" in report)
    check("Report has summary footer",                "IOC(s) processed" in report)
    check("Web enrichment flag shown (stub fires)",   "Web Enrichment" in report or
                                                      "web enrichment" in report.lower())

    # Run on a URL — URL coverage was historically broken (fixed)
    result2 = run_pipeline("http://net.gethost.pw/windro.exe")
    report2 = result2.get("report", "")
    r2 = result2.get("enriched_records", [{}])[0]
    check("URL pipeline: report generated",           bool(report2))
    check("URL pipeline: type is url",                getattr(r2, "observable_type", "") == "url",
          f"got {getattr(r2, 'observable_type', 'N/A')!r}")
    check("URL pipeline: coverage_score is a number",
          isinstance(result2.get("aggregation_summary", {})
                     .get("per_ioc", [{}])[0]
                     .get("coverage_score"), (int, float)))


# ═══════════════════════════════════════════════════════════════════════════════
# Entry point
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    print("\n" + "=" * 65)
    print("  IOC Pipeline — Live Integration Tests")
    print(f"  Feed URL: {os.getenv('IOC_FEED_URL') or os.getenv('NGROK_IOC_URL') or 'hardcoded ngrok'}")
    print(f"  OpenAI:   {'configured' if os.getenv('OPENAI_API_KEY') else 'NOT SET'}")
    print(f"  OpenCTI:  {'configured' if os.getenv('OPENCTI_URL') else 'NOT SET (feed-only mode)'}")
    print("=" * 65)

    # Run all test sections
    live_records = test_feed_connectivity()
    test_feed_parsing(live_records)
    test_stix_parser()
    test_classifier()
    test_opencti_enricher()
    test_gap_detection()
    test_web_enricher()
    test_aggregation()
    test_full_pipeline_manual()
    test_full_pipeline_batch()
    test_report_generation()

    # Final summary
    passed = sum(1 for _, ok in results if ok)
    failed = sum(1 for _, ok in results if not ok)
    total  = len(results)

    print("\n" + "=" * 65)
    print(f"  RESULTS: {passed}/{total} passed  {'🎉' if failed == 0 else '⚠️'}")
    print("=" * 65)

    if failed:
        print("\n  Failed tests:")
        for name, ok in results:
            if not ok:
                print(f"    ❌ {name}")
        sys.exit(1)
    else:
        print("\n  All tests passed.")
        sys.exit(0)


if __name__ == "__main__":
    main()