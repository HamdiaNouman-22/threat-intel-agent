"""
modules/ioc_record.py — IOCRecord data model + feed parser

FIXES FROM REVIEW:
- Renamed from data_intake.py to ioc_record.py for clarity
- Removed dead parse_opencti_observable reference
- Added url type to _PATTERN_MAP (was missing)
- fetch_iocs moved here (was in data_intake.py)

TRANSITION FIX:
- COMPANY_URL now reads from COMPANY_FEED_URL env var
- No code change needed when switching to company server
- Just set COMPANY_FEED_URL=https://your-real-server.com/iocs in .env
"""

import re
import requests
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from dotenv import load_dotenv
import os

load_dotenv()

# ── Config ──────────────────────────────────────────────────────────────────────
# NGROK_URL: your current dev feed
# COMPANY_URL: reads from .env — set COMPANY_FEED_URL when you transition
# No code change needed when switching — just update .env
NGROK_URL   = os.getenv("NGROK_FEED_URL",   "https://homostyly-fatigued-jacqualine.ngrok-free.dev/iocs")
COMPANY_URL = os.getenv("COMPANY_FEED_URL", "https://your-company-server.com/iocs")


# ── IOCRecord ───────────────────────────────────────────────────────────────────
class IOCRecord:
    """
    A single standardized IOC that flows through the entire pipeline.
    """

    def __init__(self,
                 observable_value: str,
                 observable_type: str,
                 id: str = "unknown",
                 labels: List[str] = None,
                 source: str = "User Input",
                 source_reliability: Optional[str] = None,
                 confidence: int = 0,
                 score: int = 0,
                 revoked: bool = False,
                 valid_from: Optional[str] = None,
                 valid_until: Optional[str] = None,
                 description: str = "",
                 marking: str = "TLP:CLEAR",
                 pattern: str = "",
                 ingested_at: Optional[str] = None):

        # ── Core ───────────────────────────────────────────────────────────────
        self.observable_value = observable_value
        self.observable_type  = observable_type

        # ── Feed metadata ──────────────────────────────────────────────────────
        self.id                 = id
        self.labels             = labels or []
        self.source             = source
        self.source_reliability = source_reliability
        self.confidence         = confidence
        self.score              = score
        self.revoked            = revoked
        self.valid_from         = valid_from
        self.valid_until        = valid_until
        self.description        = description
        self.marking            = marking
        self.pattern            = pattern
        self.ingested_at        = ingested_at or datetime.now(timezone.utc).isoformat()

        # ── Enrichment buckets ─────────────────────────────────────────────────
        self.shodan_data:     Dict[str, Any]       = {}
        self.virustotal_data: Dict[str, Any]       = {}
        self.alienvault_data: Dict[str, Any]       = {}
        self.mitre_ttps:      List[Dict[str, Any]] = []

        # ── Web enrichment (filled by gap_detection → web_enricher) ───────────
        self.web_enrichment_data: Dict[str, Any] = {}
        self.web_enrichment_used: bool = False

        # ── Pipeline flags ─────────────────────────────────────────────────────
        self.needs_enrichment = False
        self.enrichment_gaps: List[str] = []

        # ── Scoring (Phase 3) ──────────────────────────────────────────────────
        self.severity            = None
        self.severity_confidence = None
        self.cluster_id          = None
        self.cluster_name        = None

        # ── Classifier metadata ────────────────────────────────────────────────
        self.classifier_confidence: float = 1.0
        self.classifier_method: str = "regex"

        # ── Source tracking ────────────────────────────────────────────────────
        self.feed_mode = False

    def has_any_enrichment(self) -> bool:
        return (
            bool(self.shodan_data.get("ports")) or
            bool(self.virustotal_data.get("total")) or
            bool(self.alienvault_data.get("pulses")) or
            bool(self.mitre_ttps) or
            bool(self.web_enrichment_data)
        )

    def to_dict(self) -> Dict:
        return self.__dict__

    def __repr__(self) -> str:
        return f"IOCRecord({self.observable_type}: {self.observable_value})"


# ── STIX pattern parser ─────────────────────────────────────────────────────────
_PATTERN_MAP = [
    (r"\[ipv4-addr:value = '(.+?)'\]",          "ip"),
    (r"\[ipv6-addr:value = '(.+?)'\]",           "ip"),
    (r"\[domain-name:value = '(.+?)'\]",         "domain"),
    (r"\[hostname:value = '(.+?)'\]",            "domain"),
    (r"\[url:value = '(.+?)'\]",                 "url"),
    (r"\[file:hashes\.MD5 = '(.+?)'\]",          "hash"),
    (r"\[file:hashes\.'SHA-256' = '(.+?)'\]",    "hash"),
    (r"\[file:hashes\.'SHA-1' = '(.+?)'\]",      "hash"),
    (r"\[file:name = '(.+?)'\]",                 "filename"),
    (r"\[text:value = '(.+?)'\]",                "text"),
]

def _parse_stix_pattern(pattern: str) -> tuple[str, str]:
    for regex, ioc_type in _PATTERN_MAP:
        match = re.search(regex, pattern)
        if match:
            return ioc_type, match.group(1)
    return "unknown", pattern


# ── Feed parser ─────────────────────────────────────────────────────────────────
def parse_feed_record(raw: dict) -> IOCRecord:
    """Converts one item from the /iocs feed JSON into an IOCRecord."""
    ioc_type, ioc_value = _parse_stix_pattern(raw.get("pattern", ""))

    record = IOCRecord(
        observable_value = ioc_value,
        observable_type  = ioc_type,
        id               = raw.get("id", "unknown"),
        labels           = raw.get("labels") or [],        # FIX: handles None from feed
        source           = raw.get("created_by", "Unknown"),
        confidence       = raw.get("confidence", 0),
        score            = raw.get("score", 0),
        valid_from       = raw.get("valid_from"),
        valid_until      = raw.get("valid_until"),
        description      = raw.get("description", ""),
        pattern          = raw.get("pattern", ""),
    )
    record.feed_mode = True
    return record


# ── Feed fetcher ────────────────────────────────────────────────────────────────
def fetch_iocs(use_company: bool = False) -> List[IOCRecord]:
    """
    Pulls IOCs from the feed endpoint and returns a list of IOCRecords.

    Transition:
        Currently:  fetch_iocs(use_company=False)  → ngrok URL
        After move: fetch_iocs(use_company=True)   → company URL
        No other code needs to change. Set COMPANY_FEED_URL in .env first.
    """
    url = COMPANY_URL if use_company else NGROK_URL

    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        data = response.json()
    except requests.RequestException as e:
        print(f"[DataIntake] Feed fetch failed: {e}")
        return []

    raw_iocs = data.get("iocs", [])
    records  = [parse_feed_record(r) for r in raw_iocs]
    print(f"[DataIntake] Fetched {len(records)} IOCs from {'company' if use_company else 'ngrok'} feed")
    return records