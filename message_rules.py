"""Social-engineering signals in the message text (English and Hinglish)."""
import re

PATTERNS = [
    (20, "Creates urgency or threatens you",
     r"\b(urgent(ly)?|immediately|within \d+ ?(hours?|hrs?|minutes?)|expires? (today|tonight|soon)|"
     r"last chance|will be (blocked|suspended|closed|deactivated|disconnected)|"
     r"(has|have) been (blocked|suspended)|turant|band ho ja(ye|e)ga)\b|तुरंत"),
    (25, "Asks you to share a secret such as an OTP, PIN or password",
     r"\b(share|send|enter|tell|confirm|batao|bhejo)\b[^.!?\n]{0,40}\b(otp|upi pin|pin|cvv|password)\b"
     r"|\b(otp|upi pin|cvv)\b[^.!?\n]{0,30}\b(share|send|batao|bhejo)\b"),
    (20, "Asks you to update KYC or identity details",
     r"\b(kyc|pan card|aadhaar)\b[^.!?\n]{0,50}\b(update|verify|expired?|pending|link)\b"
     r"|\b(update|verify|complete)\b[^.!?\n]{0,30}\b(kyc|pan card|aadhaar)\b"),
    (25, "Promises a prize, reward or free gift",
     r"\b(you(\s+have)? won|congratulations[^.!?\n]{0,40}(won|selected)|lottery|lucky draw|jackpot|"
     r"free (recharge|gift|laptop|data|iphone)|claim your (prize|reward|cashback|gift)|inaam|jeet gaye)\b|इनाम"),
    (25, "Looks like an easy-money job or investment offer",
     r"\b(work from home|part[- ]time job|earn (rs\.?|₹|inr)? ?[\d,]+ ?(per|a|/) ?(day|week)|"
     r"double your money|guaranteed returns?)\b"),
    (20, "Bill, parcel or refund pressure",
     r"\b(electricity|power|parcel|package|courier|challan|refund)\b[^.!?\n]{0,60}"
     r"\b(disconnect\w*|held|pending|failed|pay|claim|click)\b"),
    (25, "Asks you to install an app or APK file",
     r"\b(install|download)\b[^.!?\n]{0,30}\b(apk|app|anydesk|quick ?support|teamviewer)\b|\.apk\b"),
    (15, "Asks you to forward the message to others",
     r"\bforward (this )?(message )?to \d+\b|\bshare (this )?(with|to) \d+ (friends|groups|people|contacts)\b"),
]

_COMPILED = [(pts, why, re.compile(rx, re.IGNORECASE)) for pts, why, rx in PATTERNS]

# Genuine banks say "never share your OTP" - that must not count against them.
_SAFETY_NOTICE = re.compile(r"\b(do not|don'?t|never)\s+(share|send|tell|enter)\b[^.!?\n]*", re.IGNORECASE)


def analyse_message(text):
    cleaned = _SAFETY_NOTICE.sub(" ", text or "")
    return [(points, reason) for points, reason, rx in _COMPILED if rx.search(cleaned)]
