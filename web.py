"""Browser pages."""
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for

from ..detector.extractor import parse_url
from ..extensions import db
from ..models import DomainListEntry, Report, Scan
from ..security import admin_required, check_rate, verify_csrf
from ..services.scan_service import MAX_TEXT, file_report, review_report, run_scan
from .stats import summary

web = Blueprint("web", __name__)


@web.route("/", methods=["GET", "POST"])
def index():
    result, message = None, ""
    if request.method == "POST":
        verify_csrf()
        if not check_rate(f"web:{request.remote_addr}"):
            abort(429)
        message = request.form.get("message", "").strip()[:MAX_TEXT]
        if message:
            result = run_scan(message, "web")
    return render_template("index.html", result=result, message=message)


@web.post("/report")
def report():
    verify_csrf()
    if not check_rate(f"report:{request.remote_addr}"):
        abort(429)
    ok = file_report(request.form.get("url", ""))
    flash("Report saved for review." if ok else "That does not look like a link.")
    return redirect(url_for("web.index"))


@web.get("/admin")
@admin_required
def admin():
    return render_template(
        "admin.html",
        stats=summary(),
        scans=Scan.query.order_by(Scan.id.desc()).limit(25).all(),
        reports=Report.query.filter_by(status="pending").order_by(Report.id).limit(50).all(),
        entries=DomainListEntry.query.order_by(DomainListEntry.domain).all(),
    )


@web.post("/admin/reports/<int:report_id>")
@admin_required
def decide(report_id):
    verify_csrf()
    item = db.get_or_404(Report, report_id)
    flash(review_report(item, request.form.get("decision") == "confirm"))
    return redirect(url_for("web.admin"))


@web.post("/admin/domains")
@admin_required
def add_domain():
    verify_csrf()
    raw = request.form.get("domain", "").strip()
    parsed = parse_url(raw) if raw and " " not in raw else None
    list_type = request.form.get("list_type")
    if parsed is None or "." not in parsed.host or list_type not in {"block", "allow"}:
        flash("Enter a valid website name.")
    else:
        entry = DomainListEntry.query.filter_by(domain=parsed.host).first()
        if entry is None:
            entry = DomainListEntry(domain=parsed.host)
            db.session.add(entry)
        entry.list_type, entry.reason = list_type, "Added by admin"
        db.session.commit()
        flash(f"Saved {parsed.host}.")
    return redirect(url_for("web.admin"))


@web.post("/admin/domains/<int:entry_id>/delete")
@admin_required
def delete_domain(entry_id):
    verify_csrf()
    db.session.delete(db.get_or_404(DomainListEntry, entry_id))
    db.session.commit()
    flash("Entry removed.")
    return redirect(url_for("web.admin"))
