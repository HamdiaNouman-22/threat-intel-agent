"""
modules/gap_detection.py — Gap Detection Node

Moved out of graph.py (as planned in Phase 2 comments).

Responsibilities:
1. Inspect enrichment_gaps on each IOCRecord after OpenCTI enrichment
2. Decide if web enrichment should be triggered
3. Call WebEnricher if gaps are actionable
4. Return updated records

This is the "architecturally sensitive" node from the work division doc —
it sits between OpenCTI enrichment and aggregation, and decides the data flow.

Pipeline position:
  enrich_[type] → gap_detection → aggregate → report
"""

from typing import List
from modules.data_intake import IOCRecord
from modules.web_enricher import WebEnricher


# Singleton — one instance reused across all calls in the session
_web_enricher = WebEnricher()


# ── Gap detectors (moved from graph.py) ────────────────────────────────────────
# These determine WHAT is missing. WebEnricher decides WHETHER to search.

def detect_ip_gaps(record: IOCRecord) -> List[str]:
    gaps = []
    if not record.shodan_data.get("ports"):
        gaps.append("no_shodan_ports")
    if not record.virustotal_data.get("total"):
        gaps.append("no_vt_data")
    if not record.alienvault_data.get("pulses"):
        gaps.append("no_otx_pulses")
    return gaps


def detect_domain_gaps(record: IOCRecord) -> List[str]:
    gaps = []
    if not record.virustotal_data.get("passive_dns"):
        gaps.append("no_passive_dns")
    if not record.alienvault_data.get("pulses"):
        gaps.append("no_otx_pulses")
    if not record.mitre_ttps:
        gaps.append("no_mitre_ttps")
    return gaps


def detect_hash_gaps(record: IOCRecord) -> List[str]:
    gaps = []
    if record.virustotal_data.get("total", 0) == 0:
        gaps.append("no_vt_data")
    if not record.alienvault_data.get("malware_families"):
        gaps.append("no_malware_family")
    return gaps


def detect_url_gaps(record: IOCRecord) -> List[str]:
    gaps = []
    if not record.virustotal_data.get("total"):
        gaps.append("no_vt_data")
    if not record.alienvault_data.get("pulses"):
        gaps.append("no_otx_pulses")
    return gaps


GAP_DETECTORS = {
    "ip":     detect_ip_gaps,
    "domain": detect_domain_gaps,
    "hash":   detect_hash_gaps,
    "url":    detect_url_gaps,
}


# ── Main node function (called by graph.py) ─────────────────────────────────────

def run_gap_detection(record: IOCRecord) -> IOCRecord:
    """
    1. Detects gaps for the record's IOC type
    2. Sets record.enrichment_gaps and record.needs_enrichment
    3. If gaps are web-searchable → calls WebEnricher
    4. Returns the (potentially web-enriched) record

    This is what graph.py's gap_detection_node calls.
    """
    ioc_type = record.observable_type.lower()
    detector = GAP_DETECTORS.get(ioc_type)

    if not detector:
        print(f"[GapDetection] Unknown type '{ioc_type}' — no gap detection")
        record.enrichment_gaps  = ["unsupported_type"]
        record.needs_enrichment = False
        return record

    gaps = detector(record)
    record.enrichment_gaps  = gaps
    record.needs_enrichment = bool(gaps)

    if gaps:
        print(f"[GapDetection] {ioc_type.upper()} {record.observable_value} — {len(gaps)} gap(s): {gaps}")
    else:
        print(f"[GapDetection] {ioc_type.upper()} {record.observable_value} — fully covered ✓")

    # ── Web enrichment fallback ─────────────────────────────────────────────────
    if record.needs_enrichment and _web_enricher.should_enrich(record):
        print(f"[GapDetection] Triggering web enrichment for {record.observable_value}")
        record = _web_enricher.enrich(record)
    else:
        if record.needs_enrichment:
            print(f"[GapDetection] Gaps present but not web-searchable — leaving for Phase 3 scoring")

    return record


# ── Dev test ────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    from modules.data_intake import IOCRecord

    print("\n" + "="*60)
    print("TEST 1: Empty IP record — should trigger web enrichment")
    r1 = IOCRecord(observable_value="1.2.3.4", observable_type="ip")
    r1 = run_gap_detection(r1)
    print(f"  Gaps: {r1.enrichment_gaps}")
    print(f"  Web used: {r1.web_enrichment_used}")

    print("\n" + "="*60)
    print("TEST 2: Fully enriched IP — should skip web enrichment")
    r2 = IOCRecord(observable_value="8.8.8.8", observable_type="ip")
    r2.shodan_data     = {"ports": [80], "asn": "AS15169", "org": "Google", "vulns": []}
    r2.virustotal_data = {"total": 80, "malicious": 0, "passive_dns": ["dns.google"]}
    r2.alienvault_data = {"pulses": [{"id": "abc"}]}
    r2 = run_gap_detection(r2)
    print(f"  Gaps: {r2.enrichment_gaps}")
    print(f"  Web used: {r2.web_enrichment_used}")

    print("\n" + "="*60)
    print("TEST 3: Empty domain — should trigger web enrichment")
    r3 = IOCRecord(observable_value="evil.com", observable_type="domain")
    r3 = run_gap_detection(r3)
    print(f"  Gaps: {r3.enrichment_gaps}")
    print(f"  Web used: {r3.web_enrichment_used}")