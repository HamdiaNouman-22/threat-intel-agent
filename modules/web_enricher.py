"""
modules/web_enricher.py — Web Enrichment Stub

This is a PLACEHOLDER for Member B's Tavily web search integration.

Current behaviour:
- Accepts an IOCRecord that has been flagged with enrichment_gaps
- Simulates what a web search response would look like
- Marks record.web_enrichment_used = True
- Returns the record with web_enrichment_data populated

When Member B delivers the real Tavily integration:
- Replace the body of _call_web_search() only
- Everything else (the gap check, the record update, the interface) stays the same
- The graph.py gap_detection_node calls this — no changes needed there either

Gaps that trigger web enrichment (per type):
  IP:     no_shodan_ports, no_vt_data
  Domain: no_passive_dns, no_otx_pulses
  Hash:   no_vt_data, no_malware_family
  URL:    no_vt_data, no_otx_pulses
"""

from typing import Dict, Any
from modules.data_intake import IOCRecord


# ── Gaps that are worth trying to fill via web search ──────────────────────────
# Only these gaps trigger a web enrichment call — not every missing field.
WEB_ENRICHMENT_TRIGGERS = {
    "ip":     {"no_shodan_ports", "no_vt_data", "vt_detections", "shodan_ports"},
    "domain": {"no_passive_dns", "no_otx_pulses", "vt_passive_dns", "otx_pulses"},
    "hash":   {"no_vt_data", "no_malware_family", "vt_detections", "otx_malware"},
    "url":    {"no_vt_data", "no_otx_pulses", "vt_detections", "otx_pulses"},
}


class WebEnricher:
    """
    Stub web enricher. Real implementation will use Tavily search API.
    Drop-in replacement: implement _call_web_search() with real Tavily call.
    """

    def __init__(self):
        # When Member B delivers: add Tavily API key here
        # self.tavily_client = TavilyClient(api_key=os.getenv("TAVILY_API_KEY"))
        print("[WebEnricher] Initialized (STUB MODE — no real web search)")

    def should_enrich(self, record: IOCRecord) -> bool:
        """
        Returns True if any of the record's gaps are web-searchable.
        Called by gap_detection_node before deciding to invoke web search.
        """
        if not record.enrichment_gaps:
            return False

        triggers = WEB_ENRICHMENT_TRIGGERS.get(record.observable_type.lower(), set())
        return bool(set(record.enrichment_gaps) & triggers)

    def enrich(self, record: IOCRecord) -> IOCRecord:
        """
        Main entry point. Checks if web enrichment is warranted, calls web search,
        updates the record, and returns it.
        """
        if not self.should_enrich(record):
            print(f"[WebEnricher] {record.observable_value} — no actionable gaps, skipping")
            return record

        print(f"[WebEnricher] Calling web search for {record.observable_type}: {record.observable_value}")
        print(f"[WebEnricher] Gaps to fill: {record.enrichment_gaps}")

        web_data = self._call_web_search(record.observable_value, record.observable_type)

        record.web_enrichment_data = web_data
        record.web_enrichment_used = True

        print(f"[WebEnricher] Web enrichment complete — got {len(web_data)} fields")
        return record

    def _call_web_search(self, ioc_value: str, ioc_type: str) -> Dict[str, Any]:
        """
        STUB — Replace this entire method body with real Tavily call.

        Real implementation (Member B):
            results = self.tavily_client.search(
                query=f"{ioc_type} threat intelligence {ioc_value}",
                search_depth="advanced",
                max_results=5
            )
            return self._parse_tavily_results(results)

        Current stub returns simulated data so the pipeline can be tested end-to-end.
        """
        print(f"[WebEnricher] [STUB] Simulating web search for {ioc_value}")

        # ── Stub response — mimics what Tavily would return ───────────────────
        # Structure matches what the report node will expect
        stub_response = {
            "query":        f"{ioc_type} threat intelligence {ioc_value}",
            "source":       "web_search_stub",
            "results": [
                {
                    "title":   f"Threat report mentioning {ioc_value}",
                    "url":     f"https://example-threat-feed.com/ioc/{ioc_value}",
                    "snippet": f"[STUB] {ioc_value} was observed in threat campaigns. "
                               f"Associated with malware distribution and C2 activity.",
                    "score":   0.85,
                }
            ],
            "summary":      f"[STUB] Web search found 1 result for {ioc_value}. "
                            f"This is placeholder data — replace with real Tavily response.",
            "threat_hints": {
                "mentioned_in_reports": True,
                "associated_malware":   ["stub_malware"],
                "confidence":           "low",   # stub data = low confidence
            }
        }

        return stub_response


# ── Dev test ────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    from modules.data_intake import IOCRecord

    enricher = WebEnricher()

    # Simulate a record that came back empty from OpenCTI
    record = IOCRecord(observable_value="1.2.3.4", observable_type="ip")
    record.enrichment_gaps = ["no_shodan_ports", "no_vt_data"]
    record.needs_enrichment = True

    print(f"\nBefore: web_enrichment_used={record.web_enrichment_used}")
    record = enricher.enrich(record)
    print(f"After:  web_enrichment_used={record.web_enrichment_used}")
    print(f"Data keys: {list(record.web_enrichment_data.keys())}")
    print(f"Summary: {record.web_enrichment_data.get('summary')}")