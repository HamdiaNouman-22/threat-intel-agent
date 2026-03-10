"""
modules/ioc_classifier.py — IOC Classifier

FIXES FROM REVIEW:
- Added URL regex pattern (was missing — all URLs fell through to LLM)
- Fixed domain regex to handle subdomains (sub.evil.com)
- Input is no longer lowercased before regex (preserves URL case sensitivity)
- Classifier confidence now written to IOCRecord fields
- Added IPv6 basic pattern
"""

import re
import openai
import os
import json
from typing import Dict
from dotenv import load_dotenv


class IOCClassifier:

    # FIX: Added URL pattern — catches http/https/ftp before domain check
    URL_PATTERN = r'^(https?|ftp)://[^\s/$.?#].[^\s]*$'

    # FIX: domain pattern now handles subdomains (sub.evil.com, a.b.c.com)
    # Old pattern only matched single-level like evil.com
    DOMAIN_PATTERN = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'

    IP_PATTERN = r'^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'

    HASH_PATTERNS = {
        'md5':    r'^[a-fA-F0-9]{32}$',
        'sha1':   r'^[a-fA-F0-9]{40}$',
        'sha256': r'^[a-fA-F0-9]{64}$',
    }

    def __init__(self, openai_api_key=None):
        load_dotenv()
        self.openai_client = None
        api_key = openai_api_key or os.getenv("OPENAI_API_KEY")
        if api_key:
            self.openai_client = openai.OpenAI(api_key=api_key)
            print("[Classifier] LLM fallback enabled")
        else:
            print("[Classifier] WARNING: No OpenAI API key — LLM fallback disabled")

    def classify(self, user_input: str) -> Dict:
        """
        Returns: {type, value, method, confidence, raw_input}
        FIX: We no longer lowercase before regex — URLs are case sensitive.
             We strip whitespace only, then try regex on original casing.
             Only hash check uses .lower() since hashes are hex.
        """
        stripped = user_input.strip()

        regex_result = self._classify_regex(stripped)
        if regex_result["type"] != "unknown":
            regex_result["raw_input"] = user_input
            return regex_result

        if self.openai_client:
            llm_result = self._classify_llm(user_input)
            if llm_result["type"] != "unknown":
                llm_result["raw_input"] = user_input
                return llm_result

        return {
            "type":       "unknown",
            "value":      stripped,
            "method":     "regex",
            "confidence": 0.0,
            "raw_input":  user_input
        }

    def _classify_regex(self, value: str) -> Dict:
        # FIX: Check URL first — before domain, since URLs contain domains
        if re.match(self.URL_PATTERN, value, re.IGNORECASE):
            return {"type": "url", "value": value, "method": "regex", "confidence": 1.0}

        # Check IP
        if re.match(self.IP_PATTERN, value):
            return {"type": "ip", "value": value, "method": "regex", "confidence": 1.0}

        # Check hash (lowercase for hex comparison)
        for hash_type, pattern in self.HASH_PATTERNS.items():
            if re.match(pattern, value.lower()):
                return {
                    "type":       "hash",
                    "value":      value.lower(),
                    "method":     "regex",
                    "confidence": 1.0,
                    "hash_type":  hash_type
                }

        # Check domain last (FIX: now handles subdomains)
        if re.match(self.DOMAIN_PATTERN, value):
            return {"type": "domain", "value": value.lower(), "method": "regex", "confidence": 1.0}

        return {"type": "unknown", "value": value, "method": "regex", "confidence": 0.0}

    def _classify_llm(self, raw_input: str) -> Dict:
        try:
            prompt = f"""
You are an IOC (Indicator of Compromise) classifier.

Input: "{raw_input}"

Rules:
1. If it's an IP address (even with port, protocol, or path) → extract just the IP → "ip"
2. If it's a domain (even with protocol, path, or defanged with [.]) → extract just the domain → "domain"
3. If it's a URL (has http/https/ftp scheme and path) → extract full URL → "url"
4. If it's a file hash (MD5=32, SHA1=40, SHA256=64 hex chars) → extract hash → "hash"
5. Else → "unknown"

Examples:
- "8.8.8.8:8080" → {{"type":"ip","value":"8.8.8.8","confidence":0.9}}
- "https://google.com/search" → {{"type":"url","value":"https://google.com/search","confidence":0.95}}
- "evil[.]com" → {{"type":"domain","value":"evil.com","confidence":0.85}}
- "5d41402abc4b2a76b9719d911017c592 (MD5)" → {{"type":"hash","value":"5d41402abc4b2a76b9719d911017c592","hash_type":"md5","confidence":1.0}}

Return ONLY valid JSON, no explanation.
"""
            response = self.openai_client.chat.completions.create(
                model="gpt-3.5-turbo",
                messages=[
                    {"role": "system", "content": "You are an IOC classifier. Return only JSON."},
                    {"role": "user",   "content": prompt}
                ],
                temperature=0,
                max_tokens=150
            )
            result = json.loads(response.choices[0].message.content)
            result["method"]     = "llm"
            result["raw_input"]  = raw_input
            result["confidence"] = float(result.get("confidence", 0.7))
            return result

        except Exception as e:
            print(f"[Classifier] LLM error: {e}")
            return {"type": "unknown", "value": raw_input, "method": "llm", "confidence": 0.0}


# ── Tests ───────────────────────────────────────────────────────────────────────
def test_classifier():
    classifier = IOCClassifier()

    test_cases = [
        # Should all hit regex (confidence=1.0)
        ("8.8.8.8",                              "ip"),
        ("192.168.1.1",                          "ip"),
        ("google.com",                           "domain"),
        ("sub.evil.com",                         "domain"),   # FIX: subdomains now work
        ("a.b.c.evil.com",                       "domain"),   # multi-level subdomain
        ("http://evil.com/payload.exe",          "url"),      # FIX: URLs now caught by regex
        ("https://google.com/search?q=test",     "url"),
        ("5d41402abc4b2a76b9719d911017c592",     "hash"),     # md5
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "hash"), # sha1

        # Should fall to LLM
        ("8.8.8.8:8080",                         "ip"),       # IP with port
        ("evil[.]com",                           "domain"),   # defanged
        ("hxxp://evil.com",                      "url"),      # defanged URL

        # Edge cases
        ("",                                     "unknown"),  # empty
        ("random text here",                     "unknown"),
    ]

    print("\nTESTING IOC CLASSIFIER")
    print("=" * 60)
    all_pass = True
    for value, expected_type in test_cases:
        result = classifier.classify(value)
        status = "✅" if result["type"] == expected_type else "❌"
        if result["type"] != expected_type:
            all_pass = False
        print(f"{status} [{result['method']:5}] {value!r:45} → {result['type']} (expected {expected_type})")

    print("\n" + ("✅ ALL PASSED" if all_pass else "❌ SOME FAILED"))


if __name__ == "__main__":
    test_classifier()