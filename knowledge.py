"""Lists the rules rely on. Extend these as new scams appear."""

# brand keyword -> domains that really belong to the brand
BRANDS = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com"},
    "onlinesbi": {"onlinesbi.sbi"},
    "hdfc": {"hdfcbank.com", "hdfc.bank.in", "hdfc.com"},
    "hdfcbank": {"hdfcbank.com", "hdfc.bank.in"},
    "icici": {"icicibank.com", "icici.bank.in"},
    "icicibank": {"icicibank.com", "icici.bank.in"},
    "axisbank": {"axisbank.com", "axis.bank.in"},
    "paytm": {"paytm.com", "paytm.in"},
    "phonepe": {"phonepe.com"},
    "gpay": {"google.com"},
    "npci": {"npci.org.in"},
    "amazon": {"amazon.in", "amazon.com", "amazonaws.com"},
    "flipkart": {"flipkart.com"},
    "myntra": {"myntra.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "google": {"google.com", "google.co.in", "goo.gl", "googleapis.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "netflix": {"netflix.com"},
    "paypal": {"paypal.com"},
    "irctc": {"irctc.co.in"},
    "indiapost": {"indiapost.gov.in"},
    "jio": {"jio.com"},
    "airtel": {"airtel.in"},
    "incometax": {"incometax.gov.in"},
    "aadhaar": {"uidai.gov.in"},
    "uidai": {"uidai.gov.in"},
    "epfo": {"epfindia.gov.in"},
}

# Distinctive enough that finding them *inside* a longer word is meaningful.
DISTINCTIVE_BRANDS = {
    "onlinesbi", "paytm", "phonepe", "flipkart", "whatsapp", "netflix", "paypal",
    "icicibank", "hdfcbank", "axisbank", "instagram", "facebook", "irctc",
}

# Only the registry can hand these out, so a scammer cannot register under them.
TRUSTED_SUFFIXES = {"gov.in", "nic.in", "bank.in", "sbi"}

TRUSTED_DOMAINS = set().union(*BRANDS.values()) | {
    "wikipedia.org", "github.com", "linkedin.com", "youtube.com", "youtu.be",
}

# Genuine platforms where anyone can publish a page or form.
USER_CONTENT_HOSTS = {
    "sites.google.com", "docs.google.com", "forms.gle", "drive.google.com",
    "forms.office.com", "storage.googleapis.com", "wa.me", "chat.whatsapp.com",
}
USER_CONTENT_SUFFIXES = (".amazonaws.com",)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "t.ly", "rebrand.ly", "s.id",
}

FREE_HOSTING = {
    "web.app", "firebaseapp.com", "github.io", "netlify.app", "vercel.app",
    "weebly.com", "000webhostapp.com", "blogspot.com", "wixsite.com",
    "pages.dev", "workers.dev", "ngrok-free.app", "ngrok.io", "trycloudflare.com",
    "glitch.me", "onrender.com",
}

RISKY_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "icu", "buzz", "click", "link",
    "work", "rest", "cam", "monster", "zip", "mov", "sbs", "cfd",
}

BAIT_WORDS = {
    "login", "signin", "verify", "verification", "secure", "update", "kyc",
    "reward", "rewards", "free", "gift", "claim", "bonus", "offer", "win",
    "account", "bank", "wallet", "refund", "support", "care", "help", "online",
    "pay", "unlock", "confirm",
}

DANGEROUS_EXTENSIONS = (".apk", ".exe", ".scr", ".bat", ".msi", ".jar", ".vbs", ".cmd")

# Two-part public suffixes (a small subset of the Public Suffix List).
MULTI_SUFFIXES = {
    "co.in", "org.in", "net.in", "gov.in", "nic.in", "ac.in", "edu.in", "res.in",
    "bank.in", "gen.in", "firm.in", "ind.in", "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "co.nz", "co.za", "com.br", "co.jp", "com.sg", "com.pk",
    "com.bd", "com.cn",
}
