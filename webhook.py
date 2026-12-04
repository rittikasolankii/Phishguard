"""Twilio calls this URL every time someone messages the WhatsApp number."""
import logging

from flask import Blueprint, Response, abort, current_app, request
from twilio.request_validator import RequestValidator
from twilio.twiml.messaging_response import MessagingResponse

from ..security import check_rate
from ..services.scan_service import hash_phone
from ..services.whatsapp import handle_message

webhook = Blueprint("webhook", __name__)
log = logging.getLogger(__name__)


def _signature_ok():
    """Prove the request really came from Twilio."""
    config = current_app.config
    if config["ALLOW_UNSIGNED_WEBHOOK"]:
        return True                      # local testing only
    if not config["TWILIO_AUTH_TOKEN"]:
        return False
    # Behind ngrok or a host's proxy, Flask sees a different URL than Twilio signed.
    url = (config["PUBLIC_BASE_URL"] + request.path) if config["PUBLIC_BASE_URL"] else request.url
    return RequestValidator(config["TWILIO_AUTH_TOKEN"]).validate(
        url, request.form, request.headers.get("X-Twilio-Signature", ""))


@webhook.post("/webhook/whatsapp")
def whatsapp():
    if not _signature_ok():
        abort(403)
    sender = request.form.get("From", "")
    if not sender:
        abort(400)

    reply = MessagingResponse()
    if not check_rate(f"wa:{hash_phone(sender)}"):
        reply.message("You are sending messages too fast. Please wait a minute.")
    elif not request.form.get("Body", "").strip() and request.form.get("NumMedia", "0") != "0":
        reply.message("I can only check text and links. I cannot read images, audio or files.")
    else:
        try:
            reply.message(handle_message(sender, request.form.get("Body", "")))
        except Exception:
            log.exception("Failed to handle WhatsApp message")
            reply.message("Sorry, the check failed. Treat the link as unsafe and try again later.")
    return Response(str(reply), mimetype="application/xml")
