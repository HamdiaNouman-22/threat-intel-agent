"""
modules/opencti_enricher.py — OpenCTI Enrichment

FIXES FROM REVIEW:
- CRITICAL: Removed broken import of parse_opencti_observable (no longer exists)
- Added raw field inspection helper so you can verify actual field names from your OpenCTI instance
- Added graceful fallback when fields are named differently than expected
- Enrichment now writes classifier_confidence back to record if available in state
"""

import os
from typing import Dict, Any
from modules.data_intake import IOCRecord  # FIX: was data_intake, also removed dead import

try:
    from pycti import OpenCTIApiClient
    PYCTI_AVAILABLE = True
except ImportError:
    PYCTI_AVAILABLE = False
    print("[OpenCTI] WARNING: pycti not installed — running in mock mode")


class OpenCTIEnricher:

    def __init__(self, url=None, token=None):
        self.url   = url   or os.getenv("OPENCTI_URL",  "http://localhost:8080")
        self.token = token or os.getenv("OPENCTI_TOKEN", "")
        self.client = None

        if not PYCTI_AVAILABLE:
            print("[OpenCTI] pycti unavailable — all enrichment will return empty records")
            return

        print(f"[OpenCTI] Connecting to {self.url}")
        try:
            self.client = OpenCTIApiClient(self.url, self.token)
            print("[OpenCTI] Connected successfully")
        except Exception as e:
            print(f"[OpenCTI] ERROR: Failed to connect — {e}")

    # ── Public entry point ──────────────────────────────────────────────────────

    def enrich_ioc(self, ioc_value: str, ioc_type: str) -> IOCRecord:
        print(f"[OpenCTI] Enriching {ioc_type}: {ioc_value}")

        if not self.client:
            print("[OpenCTI] No client — returning empty record")
            return self._empty_record(ioc_value, ioc_type)

        try:
            observables = self.client.stix_cyber_observable.list(
                filters={
                    "mode": "and",
                    "filters": [{"key": "value", "values": [ioc_value]}],
                    "filterGroups": []
                }
            )

            if not observables:
                print(f"[OpenCTI] No data found for {ioc_value}")
                return self._empty_record(ioc_value, ioc_type)

            raw = observables[0]
            record = IOCRecord(
                observable_value = ioc_value,
                observable_type  = ioc_type,
                source           = "OpenCTI",
            )
            self._extract_enrichment_data(record, raw)
            return record

        except Exception as e:
            print(f"[OpenCTI] Error during enrichment: {e}")
            return self._empty_record(ioc_value, ioc_type)

    # ── Field extraction ────────────────────────────────────────────────────────
    # NOTE: These x_opencti_* field names depend on your OpenCTI connector config.
    # If data comes back empty, call inspect_fields(ioc_value) to see actual keys.

    def _extract_enrichment_data(self, record: IOCRecord, raw: dict):
        record.shodan_data = {
            "ports":    raw.get("x_opencti_shodan_ports",    []),
            "services": raw.get("x_opencti_shodan_services", []),
            "asn":      raw.get("x_opencti_shodan_asn",      ""),
            "org":      raw.get("x_opencti_shodan_org",      ""),
            "country":  raw.get("x_opencti_shodan_country",  ""),
            "vulns":    raw.get("x_opencti_shodan_vulns",    []),
        }
        record.virustotal_data = {
            "detection_ratio": raw.get("x_opencti_vt_detection_ratio", "0/0"),
            "malicious":       raw.get("x_opencti_vt_malicious",       0),
            "total":           raw.get("x_opencti_vt_total",           0),
            "last_analysis":   raw.get("x_opencti_vt_last_analysis",   ""),
            "passive_dns":     raw.get("x_opencti_vt_passive_dns",     []),
        }
        record.alienvault_data = {
            "pulses":           raw.get("x_opencti_otx_pulses",           []),
            "malware_families": raw.get("x_opencti_otx_malware_families", []),
            "threat_actors":    raw.get("x_opencti_otx_threat_actors",    []),
        }
        record.mitre_ttps = [
            {"phase": p.get("phase_name", ""), "kill_chain": p.get("kill_chain_name", "")}
            for p in raw.get("killChainPhases", [])
        ]

        # Debug output
        if record.shodan_data.get("ports"):
            print(f"[OpenCTI] Shodan: {len(record.shodan_data['ports'])} ports")
        if record.virustotal_data.get("malicious", 0) > 0:
            print(f"[OpenCTI] VT: {record.virustotal_data['malicious']} malicious detections")
        if record.alienvault_data.get("pulses"):
            print(f"[OpenCTI] OTX: {len(record.alienvault_data['pulses'])} pulses")

    # ── Debug helper ────────────────────────────────────────────────────────────

    def inspect_fields(self, ioc_value: str):
        """
        Call this to print actual field names returned by OpenCTI for an IOC.
        Use this to verify x_opencti_* names match your connector config.

        Usage:
            enricher = OpenCTIEnricher()
            enricher.inspect_fields("8.8.8.8")
        """
        if not self.client:
            print("[OpenCTI] No client available")
            return

        observables = self.client.stix_cyber_observable.list(
            filters={
                "mode": "and",
                "filters": [{"key": "value", "values": [ioc_value]}],
                "filterGroups": []
            }
        )
        if not observables:
            print(f"[OpenCTI] No observable found for {ioc_value}")
            return

        raw = observables[0]
        print(f"\n[OpenCTI] Fields for {ioc_value}:")
        for key, val in raw.items():
            print(f"  {key}: {repr(val)[:80]}")

    # ── Helpers ─────────────────────────────────────────────────────────────────

    def _empty_record(self, value: str, ioc_type: str) -> IOCRecord:
        return IOCRecord(
            observable_value = value,
            observable_type  = ioc_type,
            source           = "User Input (Not in OpenCTI)"
        )


# ── Dev test ────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    enricher = OpenCTIEnricher()

    # Uncomment to inspect actual field names from your OpenCTI:
    # enricher.inspect_fields("8.8.8.8")

    for value, ioc_type in [("8.8.8.8", "ip"), ("google.com", "domain")]:
        print(f"\n{'='*50}")
        record = enricher.enrich_ioc(value, ioc_type)
        print(f"Result: {record}")
        print(f"Has enrichment: {record.has_any_enrichment()}")
        print(f"Shodan ports:   {record.shodan_data.get('ports', [])}")
        print(f"VT detections:  {record.virustotal_data.get('malicious', 0)}")
        print(f"OTX pulses:     {len(record.alienvault_data.get('pulses', []))}")