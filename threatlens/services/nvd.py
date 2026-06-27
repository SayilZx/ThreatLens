from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

import requests

from .cache import TTLCache


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
RISK_ORDER = {"URGENT": 4, "ELEVATED": 3, "WATCH": 2, "LOW": 1}


class NVDClient:
    def __init__(self, api_key: str | None = None, cache_ttl: int = 3600) -> None:
        self.api_key = api_key
        self.cache = TTLCache(default_ttl=cache_ttl)

    def fetch_recent_cves(self, results_per_page: int = 200) -> dict[str, Any]:
        cache_key = f"recent:{results_per_page}"
        cached = self.cache.get(cache_key)
        if cached:
            return {**cached, "cached": True}

        end = datetime.now(timezone.utc)
        start = end - timedelta(days=30)
        params = {
            "pubStartDate": _nvd_datetime(start),
            "pubEndDate": _nvd_datetime(end),
            "resultsPerPage": results_per_page,
            "startIndex": 0,
        }
        headers = {"User-Agent": "ThreatLens/1.0"}
        if self.api_key:
            headers["apiKey"] = self.api_key

        try:
            response = requests.get(NVD_URL, params=params, headers=headers, timeout=20)
            response.raise_for_status()
            raw = response.json()
            cves = [_normalize_cve(item.get("cve", {})) for item in raw.get("vulnerabilities", [])]
            self._enrich_with_epss(cves)
            for cve in cves:
                _score_operational_risk(cve)
            cves.sort(
                key=lambda item: (
                    RISK_ORDER.get(item["risk_tier"], 0),
                    item["risk_score"],
                    SEVERITY_ORDER.get(item["severity"], 0),
                    item["cvss_score"] or 0,
                    item["published"],
                ),
                reverse=True,
            )
            payload = {
                "source": "nvd",
                "cached": False,
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "total_results": raw.get("totalResults", len(cves)),
                "cves": cves,
            }
            self.cache.set(cache_key, payload)
            self.cache.set("fallback", payload)
            return payload
        except requests.RequestException as exc:
            fallback = self.cache.get("fallback")
            if fallback:
                fallback["cached"] = True
                fallback["warning"] = f"NVD request failed; showing cached data. {exc}"
                return fallback
            return {
                "source": "nvd",
                "cached": False,
                "warning": f"NVD request failed: {exc}",
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "total_results": 0,
                "cves": [],
            }

    def compute_stats(self, cves: list[dict[str, Any]]) -> dict[str, Any]:
        severity_counts = Counter(cve["severity"] for cve in cves)
        risk_counts = Counter(cve.get("risk_tier", "LOW") for cve in cves)
        day_counts: defaultdict[str, int] = defaultdict(int)
        vendor_counts: Counter[str] = Counter()
        kev_count = 0
        high_epss_count = 0

        start = datetime.now(timezone.utc).date() - timedelta(days=29)
        for offset in range(30):
            day_counts[(start + timedelta(days=offset)).isoformat()] = 0

        for cve in cves:
            if cve.get("kev"):
                kev_count += 1
            if (cve.get("epss") or 0) >= 0.5:
                high_epss_count += 1
            published = _parse_date(cve.get("published"))
            if published:
                day_counts[published.date().isoformat()] += 1
            for vendor in cve.get("vendors", []):
                vendor_counts[vendor] += 1

        return {
            "severity_distribution": {
                level: severity_counts.get(level, 0)
                for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
            },
            "risk_distribution": {
                level: risk_counts.get(level, 0)
                for level in ["URGENT", "ELEVATED", "WATCH", "LOW"]
            },
            "kev_count": kev_count,
            "high_epss_count": high_epss_count,
            "daily_counts": [
                {"date": day, "count": count}
                for day, count in sorted(day_counts.items())
            ],
            "top_vendors": [
                {"vendor": vendor, "count": count}
                for vendor, count in vendor_counts.most_common(8)
            ],
            "priority_queue": sorted(
                cves,
                key=lambda item: (item.get("risk_score", 0), item.get("epss", 0) or 0),
                reverse=True,
            )[:6],
        }

    def _enrich_with_epss(self, cves: list[dict[str, Any]]) -> None:
        ids = [cve["id"] for cve in cves if cve.get("id", "").startswith("CVE-")]
        if not ids:
            return

        scores: dict[str, dict[str, float]] = {}
        for offset in range(0, len(ids), 100):
            chunk = ids[offset:offset + 100]
            cache_key = f"epss:{','.join(chunk)}"
            cached = self.cache.get(cache_key)
            if cached is None:
                try:
                    response = requests.get(
                        EPSS_URL,
                        params={"cve": ",".join(chunk)},
                        headers={"User-Agent": "ThreatLens/1.0"},
                        timeout=12,
                    )
                    response.raise_for_status()
                    cached = response.json().get("data", [])
                    self.cache.set(cache_key, cached, ttl=3600)
                except requests.RequestException:
                    cached = []
            for item in cached:
                try:
                    scores[item["cve"]] = {
                        "epss": float(item.get("epss", 0)),
                        "percentile": float(item.get("percentile", 0)),
                    }
                except (KeyError, TypeError, ValueError):
                    continue

        for cve in cves:
            score = scores.get(cve["id"], {})
            cve["epss"] = score.get("epss")
            cve["epss_percentile"] = score.get("percentile")


def _normalize_cve(cve: dict[str, Any]) -> dict[str, Any]:
    metrics = cve.get("metrics", {})
    cvss = _extract_cvss(metrics)
    configurations = cve.get("configurations", [])
    affected = _extract_affected_products(configurations)
    descriptions = cve.get("descriptions", [])
    description = next(
        (item.get("value", "") for item in descriptions if item.get("lang") == "en"),
        descriptions[0].get("value", "") if descriptions else "No description available.",
    )

    return {
        "id": cve.get("id", "UNKNOWN"),
        "description": description,
        "severity": cvss["severity"],
        "cvss_score": cvss["score"],
        "cvss_version": cvss["version"],
        "kev": bool(cve.get("cisaExploitAdd")),
        "kev_date": cve.get("cisaExploitAdd"),
        "kev_due_date": cve.get("cisaActionDue"),
        "kev_required_action": cve.get("cisaRequiredAction"),
        "kev_vulnerability_name": cve.get("cisaVulnerabilityName"),
        "epss": None,
        "epss_percentile": None,
        "risk_score": 0,
        "risk_tier": "LOW",
        "affected_products": affected["products"],
        "vendors": affected["vendors"],
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
    }


def _extract_cvss(metrics: dict[str, Any]) -> dict[str, Any]:
    metric_priority = [
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ]
    for key, version in metric_priority:
        values = metrics.get(key) or []
        if not values:
            continue
        metric = values[0]
        cvss_data = metric.get("cvssData", {})
        score = cvss_data.get("baseScore")
        severity = metric.get("baseSeverity") or cvss_data.get("baseSeverity") or "UNKNOWN"
        return {"score": score, "severity": severity.upper(), "version": version}
    return {"score": None, "severity": "UNKNOWN", "version": None}


def _extract_affected_products(configurations: list[dict[str, Any]]) -> dict[str, list[str]]:
    products: set[str] = set()
    vendors: set[str] = set()

    def walk_node(node: dict[str, Any]) -> None:
        for match in node.get("cpeMatch", []):
            criteria = match.get("criteria", "")
            parts = criteria.split(":")
            if len(parts) >= 6:
                vendor = _clean_cpe(parts[3])
                product = _clean_cpe(parts[4])
                if vendor and vendor != "*":
                    vendors.add(vendor)
                if product and product != "*":
                    products.add(f"{vendor} {product}".strip())
        for child in node.get("nodes", []):
            walk_node(child)

    for config in configurations:
        for node in config.get("nodes", []):
            walk_node(node)

    return {
        "products": sorted(products)[:5] or ["Product data pending"],
        "vendors": sorted(vendors)[:5] or ["Unknown vendor"],
    }


def _clean_cpe(value: str) -> str:
    return value.replace("\\", "").replace("_", " ").strip()


def _score_operational_risk(cve: dict[str, Any]) -> None:
    cvss = cve.get("cvss_score") or 0
    epss = cve.get("epss") or 0
    severity = cve.get("severity", "UNKNOWN")
    severity_weight = {
        "CRITICAL": 35,
        "HIGH": 25,
        "MEDIUM": 13,
        "LOW": 5,
        "UNKNOWN": 0,
    }.get(severity, 0)
    score = min(100, round((cvss * 4) + (epss * 45) + severity_weight + (25 if cve.get("kev") else 0)))
    cve["risk_score"] = score
    if cve.get("kev") or score >= 80:
        cve["risk_tier"] = "URGENT"
    elif score >= 60:
        cve["risk_tier"] = "ELEVATED"
    elif score >= 35:
        cve["risk_tier"] = "WATCH"
    else:
        cve["risk_tier"] = "LOW"


def _nvd_datetime(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
