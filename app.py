from __future__ import annotations

import os
from datetime import datetime
from typing import Any

from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request

from threatlens.services.nvd import NVDClient
from threatlens.services.reputation import ReputationClient


load_dotenv()

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

nvd_client = NVDClient(api_key=os.getenv("NVD_API_KEY"), cache_ttl=3600)
reputation_client = ReputationClient(
    virustotal_key=os.getenv("VIRUSTOTAL_API_KEY"),
    abuseipdb_key=os.getenv("ABUSEIPDB_API_KEY"),
)


@app.route("/")
def index() -> str:
    return render_template("index.html", active_page="home")


@app.route("/platform")
def platform() -> str:
    return render_template("platform.html", active_page="platform")


@app.route("/dashboard")
def dashboard() -> str:
    return render_template("dashboard.html", active_page="dashboard")


@app.route("/reputation")
def reputation_page() -> str:
    return render_template("reputation.html", active_page="reputation")


@app.route("/about")
def about() -> str:
    return render_template("about.html", active_page="about")


@app.get("/api/cves")
def api_cves() -> Any:
    payload = nvd_client.fetch_recent_cves(results_per_page=200)
    cves = _filter_cves(payload["cves"], request.args)
    return jsonify({**payload, "count": len(cves), "cves": cves})


@app.get("/api/stats")
def api_stats() -> Any:
    payload = nvd_client.fetch_recent_cves(results_per_page=200)
    cves = _filter_cves(payload["cves"], request.args)
    return jsonify(nvd_client.compute_stats(cves))


@app.get("/api/alerts")
def api_alerts() -> Any:
    payload = nvd_client.fetch_recent_cves(results_per_page=200)
    alerts = [
        cve for cve in payload["cves"]
        if cve["severity"] in {"CRITICAL", "HIGH"} or cve.get("risk_tier") in {"URGENT", "ELEVATED"}
    ][:10]
    return jsonify({"alerts": alerts, "count": len(alerts)})


@app.post("/api/reputation")
def api_reputation() -> Any:
    body = request.get_json(silent=True) or {}
    result = reputation_client.check(str(body.get("indicator", "")))
    status = 400 if result.get("error") else 200
    return jsonify(result), status


@app.errorhandler(404)
def not_found(_: Exception) -> tuple[str, int]:
    return render_template("404.html", active_page="missing"), 404


def _filter_cves(cves: list[dict[str, Any]], args: dict[str, Any]) -> list[dict[str, Any]]:
    query = (args.get("q") or "").lower().strip()
    severity = (args.get("severity") or "ALL").upper()
    risk = (args.get("risk") or "ALL").upper()
    kev = (args.get("kev") or "ALL").upper()
    start_date = _parse_date_arg(args.get("start"))
    end_date = _parse_date_arg(args.get("end"))

    filtered = cves
    if query:
        filtered = [
            cve for cve in filtered
            if query in cve["id"].lower()
            or query in cve["description"].lower()
            or query in " ".join(cve["affected_products"]).lower()
        ]
    if severity != "ALL":
        filtered = [cve for cve in filtered if cve["severity"] == severity]
    if risk != "ALL":
        filtered = [cve for cve in filtered if cve.get("risk_tier") == risk]
    if kev == "YES":
        filtered = [cve for cve in filtered if cve.get("kev")]
    if kev == "NO":
        filtered = [cve for cve in filtered if not cve.get("kev")]
    if start_date:
        filtered = [
            cve for cve in filtered
            if _published_date(cve) and _published_date(cve) >= start_date
        ]
    if end_date:
        filtered = [
            cve for cve in filtered
            if _published_date(cve) and _published_date(cve) <= end_date
        ]
    return filtered


def _parse_date_arg(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _published_date(cve: dict[str, Any]) -> datetime | None:
    value = cve.get("published")
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "false").lower() == "true")
