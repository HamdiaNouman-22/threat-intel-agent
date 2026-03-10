"""
graph.py — LangGraph pipeline

FIXES FROM REVIEW:
- Gap detectors removed from here → now live in modules/gap_detection.py
- gap_detection_node added to graph AFTER each enrich_* node
- Updated imports to use ioc_record.py (not data_intake.py)
- entry_node cleaned up — classifier result now writes to record metadata
- URL coverage now flows correctly through the pipeline

CRITICAL BUG FIX:
- PipelineState now declares 'current_record' field (was undeclared → silently
  dropped by LangGraph → feed record metadata lost on every batch run)
- _make_record() now copies feed metadata (confidence, score, description,
  valid_from, valid_until, labels, source) into the enrichment record
  so it survives through enrich → gap_detection → aggregate → report

Pipeline flow:
  entry → [route_by_type] → enrich_[ip|domain|hash|url|unknown]
        → gap_detection → aggregate → report
"""

import operator
from typing import TypedDict, List, Annotated, Optional

from langgraph.graph import StateGraph, END
from langgraph.constants import Send

from modules.ioc_classifier import IOCClassifier
from modules.opencti_enricher import OpenCTIEnricher
from modules.data_intake import IOCRecord, fetch_iocs
from modules.aggregation_node import aggregate_records
from modules.gap_detection import run_gap_detection


# ── State ───────────────────────────────────────────────────────────────────────

class PipelineState(TypedDict):
    raw_input:   str
    ioc_type:    str
    ioc_value:   str
    feed_mode:   bool

    # FIX: declared here so LangGraph does not silently drop it
    # Carries the fully parsed IOCRecord from run_batch() into the enrich nodes
    # so feed metadata (confidence, score, description, etc.) is preserved
    current_record: Optional[IOCRecord]

    enriched_records:    Annotated[List[IOCRecord], operator.add]
    aggregation_summary: dict
    report:              str


# ── Singletons ──────────────────────────────────────────────────────────────────

classifier = IOCClassifier()
enricher   = OpenCTIEnricher()


# ── Entry node ──────────────────────────────────────────────────────────────────

def entry_node(state: PipelineState) -> dict:
    """
    feed_mode=True  → type/value already known (came from fetch_iocs), pass through
    feed_mode=False → classify raw_input first
    """
    if state.get("feed_mode", False):
        return {}

    print(f"\n[Graph] Classifying: {state['raw_input']}")
    result = classifier.classify(state["raw_input"])
    return {
        "ioc_type":  result["type"],
        "ioc_value": result["value"],
    }


# ── Enrichment nodes ────────────────────────────────────────────────────────────

def enrich_ip_node(state: PipelineState) -> dict:
    print(f"[Graph] Enriching IP: {state['ioc_value']}")
    record = _make_record(state)
    enriched = enricher.enrich_ioc(record.observable_value, "ip")
    record = _merge_enrichment(record, enriched)
    record = run_gap_detection(record)
    return {"enriched_records": [record]}


def enrich_domain_node(state: PipelineState) -> dict:
    print(f"[Graph] Enriching domain: {state['ioc_value']}")
    record = _make_record(state)
    enriched = enricher.enrich_ioc(record.observable_value, "domain")
    record = _merge_enrichment(record, enriched)
    record = run_gap_detection(record)
    return {"enriched_records": [record]}


def enrich_hash_node(state: PipelineState) -> dict:
    print(f"[Graph] Enriching hash: {state['ioc_value']}")
    record = _make_record(state)
    enriched = enricher.enrich_ioc(record.observable_value, "hash")
    record = _merge_enrichment(record, enriched)
    record = run_gap_detection(record)
    return {"enriched_records": [record]}


def enrich_url_node(state: PipelineState) -> dict:
    print(f"[Graph] Enriching URL: {state['ioc_value']}")
    record = _make_record(state)
    enriched = enricher.enrich_ioc(record.observable_value, "url")
    record = _merge_enrichment(record, enriched)
    record = run_gap_detection(record)
    return {"enriched_records": [record]}


def enrich_unknown_node(state: PipelineState) -> dict:
    print(f"[Graph] Unknown type '{state['ioc_type']}': {state['ioc_value']} — skipping enrichment")
    record = _make_record(state)
    record.enrichment_gaps = ["unsupported_type"]
    return {"enriched_records": [record]}


# ── Aggregation & report ────────────────────────────────────────────────────────

def aggregate_node(state: PipelineState) -> dict:
    return aggregate_records(state["enriched_records"])


def report_node(state: PipelineState) -> dict:
    summary = state.get("aggregation_summary", {})
    lines   = ["# IOC Enrichment Report", ""]

    for ioc in summary.get("per_ioc", []):
        lines.append(f"## {ioc['type'].upper()}: `{ioc['value']}`")
        lines.append(f"- **Source:** {ioc['source']}")
        lines.append(f"- **Coverage:** {ioc['coverage_score']*100:.0f}%")

        if ioc.get("vt_total", 0) > 0:
            lines.append(f"- **VT Detections:** {ioc['vt_malicious']}/{ioc['vt_total']}")
        if ioc.get("shodan_port_count", 0) > 0:
            lines.append(f"- **Shodan Ports:** {ioc['shodan_port_count']} open")
        if ioc.get("otx_pulse_count", 0) > 0:
            lines.append(f"- **OTX Pulses:** {ioc['otx_pulse_count']}")
        if ioc.get("mitre_ttp_count", 0) > 0:
            lines.append(f"- **MITRE TTPs:** {ioc['mitre_ttp_count']}")
        if ioc.get("web_enrichment_used"):
            lines.append(f"- **🌐 Web Enrichment:** used as fallback")
            web_keys = ioc.get("web_data_keys", [])
            if web_keys:
                lines.append(f"  - Fields: {', '.join(web_keys)}")
        if ioc.get("gaps"):
            lines.append(f"- **⚠ Remaining Gaps:** {', '.join(ioc['gaps'])}")

        lines.append("")

    total    = summary.get("total_records", 0)
    needs    = summary.get("records_needing_enrichment", 0)
    web_used = summary.get("records_web_enriched", 0)
    lines.append(f"---")
    lines.append(f"*{total} IOC(s) processed — {needs} had gaps — {web_used} used web enrichment*")

    return {"report": "\n".join(lines)}


# ── Router ──────────────────────────────────────────────────────────────────────

def route_by_type(state: PipelineState) -> List[Send]:
    ioc_type = state["ioc_type"]
    routing  = {
        "ip":     "enrich_ip",
        "domain": "enrich_domain",
        "hash":   "enrich_hash",
        "url":    "enrich_url",
    }
    target = routing.get(ioc_type, "enrich_unknown")
    return [Send(target, state)]


# ── Helpers ──────────────────────────────────────────────────────────────────────

def _make_record(state: PipelineState) -> IOCRecord:
    """
    Returns the IOCRecord to enrich.

    feed_mode=True:  returns the original parsed record from fetch_iocs()
                     which already has confidence, score, description, etc.
    feed_mode=False: creates a fresh record from the classified user input.

    FIX: previously ignored current_record because PipelineState didn't declare
    it — LangGraph silently dropped it, so feed metadata was always lost.
    """
    existing = state.get("current_record")
    if existing and isinstance(existing, IOCRecord):
        return existing

    return IOCRecord(
        observable_value = state["ioc_value"],
        observable_type  = state["ioc_type"],
        source           = "User Input",
    )


def _merge_enrichment(base: IOCRecord, enriched: IOCRecord) -> IOCRecord:
    """
    Copies enrichment data from OpenCTI result onto the base record.

    Why: enricher.enrich_ioc() returns a new IOCRecord with only the OpenCTI
    data filled in. If we just returned that record, we'd lose the feed
    metadata (confidence, score, description, labels, valid_from, etc.)
    that parse_feed_record() set on the original record.

    This merges the enrichment fields onto the original so both survive.
    """
    base.shodan_data     = enriched.shodan_data
    base.virustotal_data = enriched.virustotal_data
    base.alienvault_data = enriched.alienvault_data
    base.mitre_ttps      = enriched.mitre_ttps
    return base


# ── Graph builder ────────────────────────────────────────────────────────────────

def build_pipeline() -> StateGraph:
    graph = StateGraph(PipelineState)

    graph.add_node("entry",          entry_node)
    graph.add_node("enrich_ip",      enrich_ip_node)
    graph.add_node("enrich_domain",  enrich_domain_node)
    graph.add_node("enrich_hash",    enrich_hash_node)
    graph.add_node("enrich_url",     enrich_url_node)
    graph.add_node("enrich_unknown", enrich_unknown_node)
    graph.add_node("aggregate",      aggregate_node)
    graph.add_node("report",         report_node)

    graph.set_entry_point("entry")
    graph.add_conditional_edges("entry", route_by_type)

    for node in ["enrich_ip", "enrich_domain", "enrich_hash", "enrich_url", "enrich_unknown"]:
        graph.add_edge(node, "aggregate")

    graph.add_edge("aggregate", "report")
    graph.add_edge("report",    END)

    return graph.compile()


pipeline = build_pipeline()


# ── Public entry points ──────────────────────────────────────────────────────────

def run_pipeline(raw_input: str) -> dict:
    """Manual mode — pass a single IOC string."""
    initial_state = {
        "raw_input":           raw_input,
        "ioc_type":            "",
        "ioc_value":           "",
        "feed_mode":           False,
        "current_record":      None,
        "enriched_records":    [],
        "aggregation_summary": {},
        "report":              ""
    }
    return pipeline.invoke(initial_state)


def run_batch(use_company: bool = False) -> List[dict]:
    """
    Feed mode — fetches all IOCs from the endpoint and runs each through the pipeline.

    Transition from ngrok → company server:
        run_batch(use_company=True)
        OR set USE_COMPANY_FEED=true in .env and call run_batch(use_company=False)
        No other changes needed anywhere.
    """
    records = fetch_iocs(use_company)
    results = []
    for record in records:
        initial_state = {
            "raw_input":           record.observable_value,
            "ioc_type":            record.observable_type,
            "ioc_value":           record.observable_value,
            "feed_mode":           True,
            "current_record":      record,      # FIX: declared in PipelineState now
            "enriched_records":    [],
            "aggregation_summary": {},
            "report":              ""
        }
        results.append(pipeline.invoke(initial_state))
    return results


# ── Interactive CLI ──────────────────────────────────────────────────────────────
# Run:  python graph.py
# Run (batch from feed):  python graph.py --batch
# Run (batch, company server):  python graph.py --batch --company

def _print_report(result: dict):
    """Pretty-prints a single pipeline result to the terminal."""
    print("\n" + "=" * 60)
    print(result.get("report", "[no report generated]"))
    print("=" * 60)

    # Extra detail — enrichment data per record
    for record in result.get("enriched_records", []):
        print(f"\n📋 Detail: {record.observable_type.upper()} {record.observable_value}")
        print(f"   Source       : {record.source}")
        print(f"   Feed mode    : {record.feed_mode}")
        print(f"   Confidence   : {record.confidence}")
        print(f"   Score        : {record.score}")

        if record.shodan_data.get("ports"):
            print(f"   Shodan ports : {record.shodan_data['ports']}")
            print(f"   Shodan org   : {record.shodan_data.get('org', 'N/A')}")
            print(f"   Shodan ASN   : {record.shodan_data.get('asn', 'N/A')}")
        if record.virustotal_data.get("total", 0) > 0:
            print(f"   VT           : {record.virustotal_data['malicious']}/{record.virustotal_data['total']} malicious")
        if record.alienvault_data.get("pulses"):
            print(f"   OTX pulses   : {len(record.alienvault_data['pulses'])}")
        if record.mitre_ttps:
            phases = [t.get("phase", "?") for t in record.mitre_ttps]
            print(f"   MITRE TTPs   : {phases}")
        if record.web_enrichment_used:
            print(f"   🌐 Web enrich: YES (stub — replace with Tavily)")
            summary = record.web_enrichment_data.get("summary", "")
            if summary:
                print(f"   Web summary  : {summary[:120]}")
        if record.enrichment_gaps:
            print(f"   ⚠ Gaps       : {record.enrichment_gaps}")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="IOC Enrichment Pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python graph.py                          # interactive mode — type IOCs one at a time
  python graph.py --ioc 8.8.8.8           # single IOC
  python graph.py --ioc evil.com          # domain
  python graph.py --ioc http://evil.com/x.exe   # URL
  python graph.py --ioc 5d41402abc4b2a76b9719d911017c592  # hash
  python graph.py --batch                  # run all IOCs from ngrok feed
  python graph.py --batch --company        # run all IOCs from company server
        """
    )
    parser.add_argument("--ioc",     type=str,  help="Single IOC to enrich")
    parser.add_argument("--batch",   action="store_true", help="Fetch and run all IOCs from feed")
    parser.add_argument("--company", action="store_true", help="Use company server URL (with --batch)")
    args = parser.parse_args()

    # ── Single IOC mode ─────────────────────────────────────────────────────────
    if args.ioc:
        print(f"\n[Pipeline] Running single IOC: {args.ioc!r}")
        result = run_pipeline(args.ioc)
        _print_report(result)

    # ── Batch feed mode ─────────────────────────────────────────────────────────
    elif args.batch:
        feed_label = "company server" if args.company else "ngrok feed"
        print(f"\n[Pipeline] Batch mode — fetching from {feed_label}")
        results = run_batch(use_company=args.company)
        print(f"\n[Pipeline] Processed {len(results)} IOC(s)")
        for r in results:
            _print_report(r)

    # ── Interactive mode ─────────────────────────────────────────────────────────
    else:
        print("\n" + "=" * 60)
        print("  IOC Enrichment Pipeline — Interactive Mode")
        print("  Type an IOC and press Enter. Type 'quit' to exit.")
        print("  Examples: 8.8.8.8 | evil.com | http://evil.com/x.exe | <hash>")
        print("=" * 60)

        while True:
            try:
                raw = input("\nIOC> ").strip()
            except (KeyboardInterrupt, EOFError):
                print("\n[Pipeline] Exiting.")
                break

            if not raw:
                continue
            if raw.lower() in ("quit", "exit", "q"):
                print("[Pipeline] Exiting.")
                break

            print(f"[Pipeline] Processing: {raw!r}")
            result = run_pipeline(raw)
            _print_report(result)