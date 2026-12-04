# Explaining the project

**One line:** a WhatsApp bot and web tool that scores suspicious messages and links for
phishing risk and explains why.

## 5-minute demo
1. Web page: paste `Dear customer, KYC expired. Update now http://sbi-kyc-update.xyz/login`.
2. Paste `https://www.onlinesbi.sbi` and show it is Low risk.
3. Send `report http://odd-shop.com` through the simulator.
4. Dashboard: confirm the report.
5. Scan `http://odd-shop.com` again: it is now Dangerous.

## Likely questions
**Why rules and not only ML?** Rules need no training data and give reasons a user can
understand. ML can add to the score.

**How do you detect look-alike domains?** Common substitutions (`0`→`o`, `1`→`l`,
`rn`→`m`) and Damerau-Levenshtein distance of 1 from known brand names.

**What is SSRF and how is it prevented?** An attacker makes the server request internal
addresses. We contact only known shorteners, require public IPs, connect to the checked IP
and send HEAD requests with limits.

**How do you stop fake webhook calls?** Twilio signs each request using the auth token and
we verify the signature.

**Why hash phone numbers?** To count users without keeping their numbers. A keyed hash
(HMAC) stops guessing by anyone who lacks the key.

**Can it read all my WhatsApp chats?** No. It sees only what a user sends to the bot.

**Why split the ML data by domain?** Otherwise pages from one site land in both training
and test sets and the accuracy is inflated.

**What are the weaknesses?** See Limitations in the README. Say them openly.

## Before presenting
Read `engine.py`, `url_rules.py`, `models.py` and `webhook.py` line by line, and change one
rule yourself so you can show how it works. Be ready to say how you built the project,
including any AI help, as your institution requires.
