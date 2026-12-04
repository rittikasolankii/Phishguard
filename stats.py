from sqlalchemy import func

from ..extensions import db
from ..models import Report, Scan, ScannedURL, User


def summary():
    verdicts = dict(db.session.query(Scan.verdict, func.count(Scan.id)).group_by(Scan.verdict).all())
    top = (db.session.query(ScannedURL.domain, func.count(ScannedURL.id))
           .filter(ScannedURL.verdict == "DANGEROUS")
           .group_by(ScannedURL.domain)
           .order_by(func.count(ScannedURL.id).desc(), ScannedURL.domain)
           .limit(10).all())
    return {
        "total_scans": sum(verdicts.values()),
        "dangerous": verdicts.get("DANGEROUS", 0),
        "suspicious": verdicts.get("SUSPICIOUS", 0),
        "low_risk": verdicts.get("LOW_RISK", 0),
        "whatsapp_users": User.query.count(),
        "pending_reports": Report.query.filter_by(status="pending").count(),
        "top_dangerous_domains": [{"domain": d, "count": c} for d, c in top],
    }
