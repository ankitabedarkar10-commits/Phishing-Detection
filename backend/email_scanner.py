
import re
from datetime import datetime, timezone

# Optional spelling checker:
# Install with: pip install pyspellchecker
try:
    from spellchecker import SpellChecker  # pyright: ignore[reportMissingImports]

    spell_checker = SpellChecker()
except ImportError:
    spell_checker = None


# ---------------------------------------------------------
# URL DETECTION
# ---------------------------------------------------------


URL_REGEX = re.compile(
    r"""(?i)\b(?:(?:https?://)|(?:www\.))?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}(?::\d+)?(?:/[^\s<>"']*)?"""
)



def find_urls(text: str) -> list[str]:
    found = []

    for match in URL_REGEX.finditer(text):
        value = match.group(0).rstrip(".,;:!?)\"]}")

        if value.lower().startswith("www."):
            value = "https://" + value

        if value and value not in found:
            found.append(value)

    return found[:20]


# ---------------------------------------------------------
# SPAM AND GENERAL PHISHING RULES
# ---------------------------------------------------------

SPAM_PHRASES = {
    "you have won",
    "congratulations you won",
    "claim your prize",
    "limited time offer",
    "earn money fast",
    "work from home",
    "buy now",
    "free gift",
    "click here to claim",
    "winner",
    "act now",
    "unsubscribe",
    "special promotion",
}

PHISHING_PHRASES = {
    "verify your account",
    "account will be blocked",
    "account has been suspended",
    "confirm your password",
    "update your kyc",
    "kyc update",
    "verify your kyc",
    "share your otp",
    "send your otp",
    "enter your password",
    "reset your password",
    "unusual activity",
    "payment failed",
    "click the link",
    "login immediately",
    "bank account",
    "urgent action required",
    "your account is locked",
}

URGENCY_PHRASES = {
    "immediately",
    "urgent",
    "right now",
    "within 24 hours",
    "will be blocked",
    "last warning",
    "final notice",
}

SENSITIVE_REQUESTS = {
    "password",
    "otp",
    "one time password",
    "credit card",
    "debit card",
    "bank details",
    "cvv",
    "pin number",
}


# ---------------------------------------------------------
# SMISHING: SMS / TEXT MESSAGE SCAM INDICATORS
# ---------------------------------------------------------

SMISHING_PHRASES = {
    "parcel is on hold",
    "package is on hold",
    "delivery failed",
    "redelivery fee",
    "track your parcel",
    "update kyc",
    "kyc expires today",
    "sim will be blocked",
    "electricity will be disconnected",
    "account will be blocked",
    "click to receive your parcel",
    "pay delivery fee",
    "upi payment failed",
    "refund pending",
    "your parcel is held",
    "delivery address incomplete",
    "pay customs fee",
    "bank account blocked",
    "your sim card will be deactivated",
    "electricity bill is overdue",
    "click to cancel transaction",
}

# Extra contextual indicators often seen in SMS scams.
SMISHING_CONTEXT_PHRASES = {
    "sms verification",
    "text message",
    "delivery notification",
    "parcel delivery",
    "kyc verification",
}


# ---------------------------------------------------------
# SOCIAL MEDIA PHISHING INDICATORS
# ---------------------------------------------------------

SOCIAL_PHISHING_PHRASES = {
    "verify your blue tick",
    "verify your account to avoid suspension",
    "your account violates our policies",
    "copyright infringement",
    "claim your giveaway",
    "you have been selected",
    "you won a giveaway",
    "free followers",
    "send us your login details",
    "appeal your account suspension",
    "unusual login detected",
    "confirm your identity",
    "your page will be deleted",
    "dm us to claim",
    "your account will be suspended",
    "instagram account verification",
    "facebook account verification",
    "claim your verified badge",
    "your page violates community standards",
    "your account is at risk",
    "copyright violation detected",
    "free followers and likes",
    "verify your creator account",
    "account recovery form",
}


# ---------------------------------------------------------
# VISHING-RELATED TEXT INDICATORS
# This does not analyze actual phone calls.
# ---------------------------------------------------------

VISHING_PHRASES = {
    "call this number immediately",
    "call our customer care",
    "call the number below",
    "speak to our support agent",
    "your account will be blocked unless you call",
    "share otp over the call",
    "tell me your otp",
    "install remote access app",
    "download anydesk",
    "download teamviewer",
    "screen sharing app",
    "give remote access",
    "share your screen",
    "tell us your banking password",
    "call our helpline immediately",
    "your bank account is blocked call",
    "verify your bank details over the phone",
    "press 1 to verify your account",
    "provide your otp on the call",
    "install this application for support",
}


# ---------------------------------------------------------
# COMMON MISSPELLINGS
# ---------------------------------------------------------

COMMON_MISSPELLINGS = {
    "congratulation": "congratulations",
    "recieve": "receive",
    "recieved": "received",
    "seperate": "separate",
    "definately": "definitely",
    "occured": "occurred",
    "verfy": "verify",
    "immediatly": "immediately",
    "passwrod": "password",
    "succesful": "successful",
    "clickk": "click",
    "wining": "winning",
}


# ---------------------------------------------------------
# BASIC GRAMMAR RULES
# ---------------------------------------------------------

GRAMMAR_RULES = [
    (
        re.compile(r"\bi\b"),
        "Capitalize 'I' when used as a pronoun.",
    ),
    (
        re.compile(r"\byour welcome\b", re.IGNORECASE),
        "If you mean a polite response, write 'you're welcome'.",
    ),
    (
        re.compile(
            r"\b(could of|would of|should of)\b",
            re.IGNORECASE,
        ),
        "Use 'could have', 'would have', or 'should have'.",
    ),
    (
        re.compile(r"\b(is are|are is|am are)\b", re.IGNORECASE),
        "Check subject-verb agreement.",
    ),
    (
        re.compile(r"\s{2,}"),
        "Remove repeated spaces.",
    ),
    (
        re.compile(r"[!?]{3,}"),
        "Avoid excessive repeated punctuation.",
    ),
]


# ---------------------------------------------------------
# SPELLING CHECK
# ---------------------------------------------------------


TECHNICAL_WORDS = {
    "http", "https", "www", "url", "urls", "ip", "api",
    "html", "css", "json", "ssl", "tls", "otp", "kyc",
    "gmail", "google", "whatsapp", "linkedin", "instagram",
    "facebook", "microsoft", "paypal", "upi", "pdf"
}


def spelling_check(text: str) -> dict:
    errors = []

    # Remove URLs and email addresses before checking spelling.
    clean_text = re.sub(
        r"https?://\S+|www\.\S+|\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b",
        " ",
        text,
        flags=re.IGNORECASE
    )

    tokens = re.findall(r"\b[A-Za-z]{3,}\b", clean_text)
    seen = set()

    for word in tokens:
        lower = word.lower()

        if lower in seen or lower in TECHNICAL_WORDS:
            continue

        seen.add(lower)

        suggestion = COMMON_MISSPELLINGS.get(lower)

        if suggestion:
            errors.append({
                "word": word,
                "suggestions": [suggestion],
                "source": "common_misspelling_rule",
            })
            continue

        if spell_checker is not None and lower not in spell_checker:
            candidates = list(spell_checker.candidates(lower) or [])

            suggestions = sorted(
                candidates,
                key=lambda item: abs(len(item) - len(lower))
            )[:3]

            if suggestions:
                errors.append({
                    "word": word,
                    "suggestions": suggestions,
                    "source": "dictionary",
                })

        if len(errors) >= 50:
            break

    return {
        "available": spell_checker is not None,
        "error_count": len(errors),
        "errors": errors,
        "note": (
            "Dictionary-based results can incorrectly flag "
            "names, brands, abbreviations or Hinglish words."
        ),
    }


# ---------------------------------------------------------
# GRAMMAR CHECK
# ---------------------------------------------------------

def grammar_check(text: str) -> dict:
    issues = []

    for pattern, explanation in GRAMMAR_RULES:
        for match in pattern.finditer(text):
            issues.append({
                "text": match.group(0),
                "position": match.start(),
                "suggestion": explanation,
            })

            if len(issues) >= 50:
                break

        if len(issues) >= 50:
            break

    return {
        "available": True,
        "issue_count": len(issues),
        "issues": issues,
        "note": (
            "This is a basic rule-based check, not a complete "
            "grammar or sentence-rewriting engine."
        ),
    }


# ---------------------------------------------------------
# MESSAGE ANALYSIS
# ---------------------------------------------------------

def analyze_message(
    text: str,
    subject: str = "",
    sender: str = "",
) -> dict:

    combined = "\n".join(
        part for part in [subject, sender, text] if part
    ).strip()

    lowered = combined.lower()

    # Match configured phrases.
    matched_spam = sorted(
        phrase for phrase in SPAM_PHRASES
        if phrase in lowered
    )

    matched_phishing = sorted(
        phrase for phrase in PHISHING_PHRASES if phrase in lowered
    )
    matched_urgency = sorted(
        phrase for phrase in URGENCY_PHRASES if phrase in lowered
    )
    matched_sensitive = sorted(
        phrase for phrase in SENSITIVE_REQUESTS if phrase in lowered
    )

    urls = find_urls(combined)

    # Heuristic scores are risk indicators, not calibrated probabilities.
    spam_score = min(
        100,
        len(matched_spam) * 18
        + (10 if len(urls) >= 3 else 0)
        + (10 if "unsubscribe" in lowered else 0),
    )
    phishing_score = min(
        100,
        len(matched_phishing) * 18
        + len(matched_urgency) * 8
        + len(matched_sensitive) * 12
        + (10 if urls else 0),
    )

    # Don't label every message with one keyword as confirmed malicious.
    spam_label = "Likely Spam" if spam_score >= 35 else "No strong spam indicators"
    phishing_label = (
        "High Risk" if phishing_score >= 50
        else "Suspicious" if phishing_score >= 25
        else "Lower Risk Indicators"
    )

    spelling = spelling_check(combined)
    grammar = grammar_check(combined)

    reasons = []
    if matched_spam:
        reasons.append("Spam phrases: " + ", ".join(matched_spam))
    if matched_phishing:
        reasons.append("Phishing phrases: " + ", ".join(matched_phishing))
    if matched_urgency:
        reasons.append("Urgency tactics: " + ", ".join(matched_urgency))
    if matched_sensitive:
        reasons.append("Sensitive information terms: " + ", ".join(matched_sensitive))
    if urls:
        reasons.append(f"Found {len(urls)} URL(s); analyze destinations separately.")
    if not reasons:
        reasons.append("No configured high-risk phrases were detected.")

    recommendations = [
        "Do not share passwords, OTPs, PINs or banking details in response to an unexpected message.",
        "Verify the sender using an official website, app or phone number found independently.",
        "A low score does not prove that the message is safe.",
    ]

    if phishing_score >= 25 or spam_score >= 35:
        recommendations.insert(
            0,
            "Avoid clicking links or replying until the message is independently verified.",
        )

    if urls:
        recommendations.append(
            "Review extracted links with the URL Scanner before visiting them."
        )

    return {
        "success": True,
        "content_type": "email" if subject or sender else "message",
        "spam": {
            "label": spam_label,
            "score": spam_score,
            "matched_phrases": matched_spam,
            "note": "Heuristic score, not a trained-model probability.",
        },
        "phishing": {
            "label": phishing_label,
            "risk_score": phishing_score,
            "matched_phrases": matched_phishing,
            "urgency_indicators": matched_urgency,
            "sensitive_information_indicators": matched_sensitive,
        },
        "urls": urls,
        "spelling": spelling,
        "grammar": grammar,
        "reasons": reasons,
        "recommendations": recommendations,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "limitations": [
            "This is rule-based analysis and may produce false positives or miss new attack patterns.",
            "Spelling and grammar checks are lightweight and primarily intended for English text.",
            "A detected phrase does not establish that a message is malicious.",
            "Extracted URLs are not automatically opened or fetched by this module.",
        ],
    }
