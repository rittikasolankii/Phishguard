"""The bot's conversation: what it understands and how it answers."""
from ..detector.engine import DANGEROUS, LOW, SUSPICIOUS
from ..detector.extractor import defang
from ..extensions import db
from .scan_service import file_report, get_user, run_scan

HELP = (
    "🛡️ *PhishGuard*\n"
    "Forward or paste any suspicious message or link and I will check it.\n\n"
    "• *report <link>* - report a scam link\n"
    "• *help* - show this message\n\n"
    "Do not tap the link first. I never need your OTP, PIN or password."
)

HEADLINES = {
    DANGEROUS: "🔴 *DANGEROUS* - do not open",
    SUSPICIOUS: "🟠 *SUSPICIOUS* - be careful",
    LOW: "🟢 *LOW RISK* - no major warning signs",
}

ADVICE = {
    DANGEROUS: "Do not tap the link or share any details. Delete the message and block the sender. "
               "If you lost money in India, call 1930 or visit cybercrime.gov.in.",
    SUSPICIOUS: "Check with the company using its official app or website before doing anything.",
    LOW: "This is not a guarantee of safety. Never share an OTP, PIN or password.",
}


def format_reply(result):
    if not result.urls and not result.message_reasons:
        return "I found no link or common scam wording in that message.\n\nSend *help* for options."

    lines = [HEADLINES[result.verdict], f"Risk score: {result.score}/100"]
    for item in result.urls:
        lines += ["", f"🔗 {defang(item.url)[:120]}"]
        if item.final_url:
            lines.append(f"↪ leads to {defang(item.final_url)[:120]}")
        lines += [f"• {reason}" for reason in item.reasons[:4]]
    if result.message_reasons:
        lines += ["", "*Message warning signs*"]
        lines += [f"• {reason}" for reason in result.message_reasons[:4]]
    if result.skipped_urls:
        lines += ["", f"⚠️ {result.skipped_urls} more link(s) were NOT checked."]
    lines += [""] + result.notes + [ADVICE[result.verdict]]
    return "\n".join(lines)[:1550]      # WhatsApp via Twilio caps a message at 1600


def handle_message(sender, body):
    """Return the reply text for one incoming WhatsApp message."""
    body = (body or "").strip()
    command = body.lower()
    if command in {"", "help", "hi", "hello", "start", "menu"}:
        return HELP

    user = get_user(sender)
    db.session.commit()
    if command == "report" or command.startswith("report "):
        if file_report(body[6:].strip(), user):
            return "✅ Thank you. The link was saved for review."
        return "Send it like this: report http://example.com"
    return format_reply(run_scan(body, "whatsapp", user))
