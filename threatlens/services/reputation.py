from __future__ import annotations

import base64
import ipaddress
from typing import Any
from urllib.parse import urlparse

import requests


class ReputationClient:
    def __init__(self, virustotal_key: str | None, abuseipdb_key: str | None) -> None:
        self.virustotal_key = virustotal_key
        self.abuseipdb_key = abuseipdb_key

    def check(self, indicator: str) -> dict[str, Any]:
        raw_indicator = indicator.strip()
        if not raw_indicator:
            return {"error": "Enter an IP address or domain."}

        normalized = _normalize_indicator(raw_indicator)
        is_ip = normalized["type"] == "ip"
        vt = self._check_virustotal(normalized["lookup"], normalized["type"])
        abuse = self._check_abuseipdb(normalized["lookup"]) if is_ip else {"skipped": "AbuseIPDB supports IP lookups."}
        score = _combined_score(vt, abuse)

        return {
            "indicator": raw_indicator,
            "normalized_indicator": normalized["display"],
            "type": normalized["type"],
            "verdict": _verdict(score),
            "threat_score": score,
            "malicious_detections": vt.get("malicious", 0),
            "suspicious_detections": vt.get("suspicious", 0),
            "country": abuse.get("country") or vt.get("country") or "Unknown",
            "isp": abuse.get("isp") or "Unknown",
            "sources": {
                "virustotal": vt,
                "abuseipdb": abuse,
            },
        }

    def _check_virustotal(self, indicator: str, indicator_type: str) -> dict[str, Any]:
        if not self.virustotal_key:
            return {"configured": False, "message": "VirusTotal key not configured."}

        path = {
            "ip": "ip_addresses",
            "domain": "domains",
            "url": "urls",
        }[indicator_type]
        lookup = _virustotal_url_id(indicator) if indicator_type == "url" else indicator
        url = f"https://www.virustotal.com/api/v3/{path}/{lookup}"
        try:
            response = requests.get(
                url,
                headers={"x-apikey": self.virustotal_key},
                timeout=15,
            )
            if response.status_code == 404:
                return {
                    "configured": True,
                    "message": "VirusTotal has no existing report for this indicator.",
                    "malicious": 0,
                    "suspicious": 0,
                }
            response.raise_for_status()
            data = response.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            return {
                "configured": True,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "country": data.get("country"),
                "reputation": data.get("reputation", 0),
            }
        except requests.RequestException as exc:
            return {"configured": True, "error": str(exc), "malicious": 0, "suspicious": 0}

    def _check_abuseipdb(self, indicator: str) -> dict[str, Any]:
        if not self.abuseipdb_key:
            return {"configured": False, "message": "AbuseIPDB key not configured."}

        try:
            response = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": indicator, "maxAgeInDays": 90, "verbose": ""},
                headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
                timeout=15,
            )
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "configured": True,
                "abuse_confidence": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
                "usage_type": data.get("usageType"),
            }
        except requests.RequestException as exc:
            return {"configured": True, "error": str(exc), "abuse_confidence": 0}


def _is_ip(indicator: str) -> bool:
    try:
        ipaddress.ip_address(indicator)
        return True
    except ValueError:
        return False


def _normalize_indicator(indicator: str) -> dict[str, str]:
    parsed = urlparse(indicator)
    if parsed.scheme and parsed.netloc:
        return {
            "type": "url",
            "lookup": indicator,
            "display": indicator,
        }

    hostname = indicator.split("/", 1)[0].strip().lower()
    if _is_ip(hostname):
        return {"type": "ip", "lookup": hostname, "display": hostname}
    return {"type": "domain", "lookup": hostname, "display": hostname}


def _virustotal_url_id(url: str) -> str:
    encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


def _combined_score(vt: dict[str, Any], abuse: dict[str, Any]) -> int:
    vt_score = min(100, (vt.get("malicious", 0) * 12) + (vt.get("suspicious", 0) * 6))
    abuse_score = abuse.get("abuse_confidence", 0) or 0
    return int(max(vt_score, abuse_score))


def _verdict(score: int) -> str:
    if score >= 70:
        return "MALICIOUS"
    if score >= 25:
        return "SUSPICIOUS"
    return "CLEAN"
