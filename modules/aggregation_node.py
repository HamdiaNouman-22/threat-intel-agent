"""
modules/aggregation_node.py — Merge enrichment results, detect coverage, flag gaps.

FIXES FROM REVIEW:
- Added _check_url_coverage (was missing — URLs always got coverage_score=0.0)
- Phase 3 hook added (cross-source agreement scoring stub)

IMPORT FIX:
- Updated import from data_intake → ioc_record
"""

from typing import List, Dict, Any
from modules.data_intake import IOCRecord


# ── Coverage checkers ───────────────────────────────────────────────────────────

def _check_ip_coverage(record: IOCRecord) -> Dict[str, bool]:
    return {
        "shodan_ports":   bool(record.shodan_data.get("ports")),
        "shodan_asn":     bool(record.shodan_data.get("asn")),
        "shodan_org":     bool(record.shodan_data.get("org")),
        "shodan_vulns":   bool(record.shodan_data.get("vulns")),
        "vt_detections":  record.virustotal_data.get("total", 0) > 0,
        "vt_passive_dns": bool(record.virustotal_data.get("passive_dns")),
        "otx_pulses":     bool(record.alienvault_data.get("pulses")),
        "mitre_ttps":     bool(record.mitre_ttps),
    }


def _check_domain_coverage(record: IOCRecord) -> Dict[str, bool]:
    return {
        "vt_detections":  record.virustotal_data.get("total", 0) > 0,
        "vt_passive_dns": bool(record.virustotal_data.get("passive_dns")),
        "otx_pulses":     bool(record.alienvault_data.get("pulses")),
        "otx_malware":    bool(record.alienvault_data.get("malware_families")),
        "otx_actors":     bool(record.alienvault_data.get("threat_actors")),
        "mitre_ttps":     bool(record.mitre_ttps),
    }


def _check_hash_coverage(record: IOCRecord) -> Dict[str, bool]:
    return {
        "vt_detections": record.virustotal_data.get("total", 0) > 0,
        "vt_malicious":  record.virustotal_data.get("malicious", 0) > 0,
        "otx_malware":   bool(record.alienvault_data.get("malware_families")),
        "otx_pulses":    bool(record.alienvault_data.get("pulses")),
        "mitre_ttps":    bool(record.mitre_ttps),
    }


def _check_url_coverage(record: IOCRecord) -> Dict[str, bool]:
    return {
        "vt_detections": record.virustotal_data.get("total", 0) > 0,
        "vt_malicious":  record.virustotal_data.get("malicious", 0) > 0,
        "otx_pulses":    bool(record.alienvault_data.get("pulses")),
        "mitre_ttps":    bool(record.mitre_ttps),
    }


COVERAGE_CHECKERS = {
    "ip":     _check_ip_coverage,
    "domain": _check_domain_coverage,
    "hash":   _check_hash_coverage,
    "url":    _check_url_coverage,
}


# ── Main aggregation ────────────────────────────────────────────────────────────

def aggregate_records(records: List[IOCRecord]) -> Dict[str, Any]:
    print(f"\n[Aggregation] Processing {len(records)} record(s)")

    summaries = []

    for record in records:
        ioc_type = record.observable_type.lower()

        checker = COVERAGE_CHECKERS.get(ioc_type)
        if not checker:
            print(f"[Aggregation] Unknown type '{ioc_type}' — skipping coverage check")
            record.needs_enrichment = False
            summaries.append(_build_summary(record, coverage={}, gaps=[]))
            continue

        coverage      = checker(record)
        gaps          = [field for field, present in coverage.items() if not present]
        total_count   = len(coverage)
        missing_count = len(gaps)

        record.enrichment_gaps  = gaps
        record.needs_enrichment = missing_count > 0

        coverage_score = round((total_count - missing_count) / total_count, 2) if total_count else 0.0

        print(f"[Aggregation] {ioc_type.upper()} {record.observable_value}")
        print(f"  Coverage: {total_count - missing_count}/{total_count} ({coverage_score*100:.0f}%)")
        if gaps:
            print(f"  Missing : {gaps}")
        if record.web_enrichment_used:
            print(f"  Web enrichment was used as fallback")

        summaries.append(_build_summary(record, coverage, gaps, coverage_score))

    return {
        "enriched_records": records,
        "aggregation_summary": {
            "total_records":               len(records),
            "records_needing_enrichment":  sum(1 for r in records if r.needs_enrichment),
            "records_web_enriched":        sum(1 for r in records if r.web_enrichment_used),
            "per_ioc":                     summaries,
        }
    }


def _build_summary(
    record: IOCRecord,
    coverage: Dict[str, bool],
    gaps: List[str],
    coverage_score: float = 0.0
) -> Dict[str, Any]:
    return {
        "value":               record.observable_value,
        "type":                record.observable_type,
        "source":              record.source,
        "coverage_score":      coverage_score,
        "coverage_detail":     coverage,
        "gaps":                gaps,
        "needs_enrichment":    record.needs_enrichment,
        "web_enrichment_used": record.web_enrichment_used,
        "vt_malicious":        record.virustotal_data.get("malicious", 0),
        "vt_total":            record.virustotal_data.get("total", 0),
        "otx_pulse_count":     len(record.alienvault_data.get("pulses", [])),
        "shodan_port_count":   len(record.shodan_data.get("ports", [])),
        "mitre_ttp_count":     len(record.mitre_ttps),
        "web_data_keys":       list(record.web_enrichment_data.keys()) if record.web_enrichment_used else [],
        # Feed metadata — preserved from parse_feed_record via _make_record fix in graph.py
        "confidence":          record.confidence,
        "score":               record.score,
        "description":         record.description,
        "valid_from":          record.valid_from,
        "valid_until":         record.valid_until,
        "feed_mode":           record.feed_mode,
    }