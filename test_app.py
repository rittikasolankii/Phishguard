import base64
import re

from twilio.request_validator import RequestValidator

from app.models import DomainListEntry, Report, Scan, User

ADMIN = {"Authorization": "Basic " + base64.b64encode(b"admin:pass123").decode()}
BAD_LINK = "http://sbi-kyc-update.xyz/login?session=secret123"


def csrf_from(client, path="/", headers=None):
    page = client.get(path, headers=headers).get_data(as_text=True)
    return re.search(r'name="csrf" value="([^"]+)"', page).group(1)


def send_whatsapp(client, body, signature=None):
    data = {"From": "whatsapp:+919999999999", "Body": body, "NumMedia": "0"}
    if signature is None:
        signature = RequestValidator("test-token").compute_signature(
            "https://example.test/webhook/whatsapp", data)
    return client.post("/webhook/whatsapp", data=data, headers={"X-Twilio-Signature": signature})


def test_api_scan_and_storage(app, client):
    response = client.post("/api/scan", json={"text": BAD_LINK})
    assert response.get_json()["verdict"] == "DANGEROUS"
    with app.app_context():
        stored = Scan.query.one().urls[0].url
        assert "secret123" not in stored


def test_api_rejects_bad_input(client):
    assert client.post("/api/scan", json={"text": 5}).status_code == 400
    assert client.post("/api/scan", data="hello").status_code == 400


def test_whatsapp_reply_and_phone_privacy(app, client):
    response = send_whatsapp(client, f"KYC expired, update now {BAD_LINK}")
    body = response.get_data(as_text=True)
    assert response.status_code == 200 and "DANGEROUS" in body
    assert "http://sbi" not in body                    # link must not be clickable
    with app.app_context():
        assert "9999999999" not in User.query.one().phone_hash


def test_whatsapp_rejects_forged_request(client):
    assert send_whatsapp(client, "hi", signature="forged").status_code == 403


def test_whatsapp_report_then_admin_confirm_blocks_site(app, client):
    assert "saved for review" in send_whatsapp(client, "report http://odd-shop.com/x").get_data(as_text=True)
    with app.app_context():
        report_id = Report.query.one().id
    token = csrf_from(client, "/admin", ADMIN)
    client.post(f"/admin/reports/{report_id}", headers=ADMIN,
                data={"csrf": token, "decision": "confirm"})
    with app.app_context():
        assert DomainListEntry.query.one().domain == "odd-shop.com"
    assert client.post("/api/scan", json={"text": "http://odd-shop.com"}).get_json()["score"] == 100


def test_shared_site_is_never_blocklisted(app, client):
    client.post("/api/report", json={"url": "https://bit.ly/abc"})
    token = csrf_from(client, "/admin", ADMIN)
    client.post("/admin/reports/1", headers=ADMIN, data={"csrf": token, "decision": "confirm"})
    with app.app_context():
        assert DomainListEntry.query.count() == 0


def test_admin_needs_password_and_limits_guessing(client):
    assert client.get("/admin").status_code == 401
    wrong = {"Authorization": "Basic " + base64.b64encode(b"admin:no").decode()}
    for _ in range(5):
        assert client.get("/admin", headers=wrong).status_code == 401
    assert client.get("/admin", headers=ADMIN).status_code == 429


def test_web_form_needs_csrf(client):
    assert client.post("/", data={"message": BAD_LINK}).status_code == 400
    token = csrf_from(client)
    page = client.post("/", data={"csrf": token, "message": BAD_LINK}).get_data(as_text=True)
    assert "Dangerous" in page


def test_html_is_escaped(client):
    token = csrf_from(client)
    page = client.post("/", data={"csrf": token, "message": "<script>alert(1)</script>"})
    assert b"<script>alert" not in page.data


def test_rate_limit(app, client):
    app.config["RATE_LIMIT_PER_MINUTE"] = 2
    codes = [client.post("/api/scan", json={"text": "a.com"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
