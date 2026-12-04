"""JSON API."""
from dataclasses import asdict

from flask import Blueprint, jsonify, request

from ..security import admin_required, check_rate
from ..services.scan_service import file_report, run_scan
from .stats import summary

api = Blueprint("api", __name__)


def _json_field(name):
    data = request.get_json(silent=True)
    value = data.get(name) if isinstance(data, dict) else None
    return value.strip() if isinstance(value, str) else ""


@api.get("/health")
def health():
    return jsonify(status="ok")


@api.post("/api/scan")
def scan():
    if not check_rate(f"api:{request.remote_addr}"):
        return jsonify(error="Too many requests. Wait a minute."), 429
    text = _json_field("text")
    if not text:
        return jsonify(error='Send JSON like {"text": "message or link"}'), 400
    return jsonify(asdict(run_scan(text, "api")))


@api.post("/api/report")
def report():
    if not check_rate(f"report:{request.remote_addr}"):
        return jsonify(error="Too many requests. Wait a minute."), 429
    if not file_report(_json_field("url")):
        return jsonify(error='Send JSON like {"url": "http://..."}'), 400
    return jsonify(status="saved"), 201


@api.get("/api/stats")
@admin_required
def stats():
    return jsonify(summary())
