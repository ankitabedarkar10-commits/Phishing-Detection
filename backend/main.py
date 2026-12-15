
import certifi
import hashlib
import io
import zipfile
import tldextract
import difflib
import ipaddress
import json
import os
import re
import socket
import sqlite3
import ssl
import urllib.error
import urllib.parse
import urllib.request

from pathlib import PurePosixPath, Path
from datetime import datetime, timezone
from threading import Lock
from typing import Literal
from urllib.parse import urlparse

import phonenumbers
from phonenumbers import carrier, geocoder

from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from email_scanner import analyze_message


# ============================================================
# APP CONFIGURATION
# ============================================================

app = FastAPI(
    title="Phishing Detection API",
    description="Multi-module phishing detection backend",
    version="2.3.1",
)

FRONTEND_URL = os.getenv("FRONTEND_URL", "").strip().rstrip("/")

ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

if FRONTEND_URL:
    ALLOWED_ORIGINS.append(FRONTEND_URL)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# URL SCANNER CONFIGURATION
# ============================================================

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "verification", "secure", "account",
    "password", "update", "signin", "sign-in", "wallet",
    "banking", "payment", "confirm", "recover", "authenticate",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly",
    "rebrand.ly", "rb.gy", "ow.ly", "buff.ly", "tiny.cc",
    "lnkd.in", "soo.gd", "s.id", "short.io", "trib.al",
    "v.gd", "bl.ink", "t.ly", "reurl.cc",
}

KNOWN_BRANDS = {
    "google", "microsoft", "apple", "amazon", "paypal",
    "facebook", "instagram", "whatsapp", "netflix", "adobe",
    "github", "outlook", "icloud", "linkedin", "dropbox",
    "telegram", "coinbase", "binance", "steam", "sbi",
    "hdfcbank", "icicibank", "onlinesbi", "paytm",
}

URL_PATTERN_LIMIT = 2048
BATCH_LIMIT = 50
NETWORK_TIMEOUT = 3
NEW_DOMAIN_DAYS = 30

GOOGLE_SAFE_BROWSING_API_KEY = os.getenv(
    "GOOGLE_SAFE_BROWSING_API_KEY", ""
)


# ============================================================
# REQUEST MODELS
# ============================================================

class URLScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)


class BatchScanRequest(BaseModel):
    urls: list[str] = Field(min_length=1, max_length=BATCH_LIMIT)


class EmailScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000)
    subject: str = Field(default="", max_length=500)
    sender: str = Field(default="", max_length=320)


class PhoneScanRequest(BaseModel):
    phone_number: str = Field(min_length=5, max_length=25)
    region: str | None = None


class PhoneReportRequest(BaseModel):
    phone_number: str = Field(min_length=5, max_length=25)
    region: str | None = None

    category: Literal[
        "spam", "scam", "not_spam", "not_scam"
    ]

    reason: Literal[
        "unsolicited_calls",
        "suspicious_sms",
        "fake_identity",
        "money_request",
        "legitimate_contact",
        "other",
    ] = "other"


# ============================================================
# COMMON HELPERS
# ============================================================

def is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def make_signal(name: str, status: str, detail: str) -> dict:
    return {
        "name": name,
        "status": status,
        "detail": detail,
    }


# ============================================================
# URL NORMALIZATION
# ============================================================

def normalize_url(raw_url: str) -> str:
    value = raw_url.strip()

    if not value:
        raise ValueError("URL cannot be empty.")

    if len(value) > URL_PATTERN_LIMIT:
        raise ValueError(
            f"URL exceeds the {URL_PATTERN_LIMIT}-character limit."
        )

    if any(ord(char) < 32 for char in value):
        raise ValueError("URL contains invalid control characters.")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "https://" + value

    try:
        parsed = urlparse(value)

        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("Only HTTP and HTTPS URLs are supported.")

        if not parsed.hostname:
            raise ValueError("A valid hostname is required.")

        if parsed.username is not None or parsed.password is not None:
            raise ValueError(
                "URLs containing embedded credentials are not supported."
            )

        _ = parsed.port
        hostname = parsed.hostname

        if not is_ip_address(hostname):
            hostname_ascii = hostname.encode("idna").decode("ascii")

            if len(hostname_ascii) > 253:
                raise ValueError("Hostname is too long.")

            labels = hostname_ascii.rstrip(".").split(".")

            if any(not label or len(label) > 63 for label in labels):
                raise ValueError("Hostname contains an invalid label.")

    except UnicodeError as exc:
        raise ValueError(
            "Hostname contains invalid international characters."
        ) from exc

    except ValueError as exc:
        if str(exc) == "Invalid IPv6 URL":
            raise ValueError(
                "URL contains an invalid IPv6 hostname."
            ) from exc
        raise

    return value


def get_domain_parts(hostname: str) -> dict:
    host = hostname.lower().strip(".")

    if is_ip_address(host):
        return {
            "hostname": host,
            "labels": [host],
            "subdomain_count": 0,
            "tld": "",
            "base_domain": host,
        }

    extracted = tldextract.extract(host)

    base_domain = (
        f"{extracted.domain}.{extracted.suffix}"
        if extracted.domain and extracted.suffix
        else host
    )

    return {
        "hostname": host,
        "labels": [part for part in host.split(".") if part],
        "subdomain_count": (
            len(extracted.subdomain.split("."))
            if extracted.subdomain
            else 0
        ),
        "tld": extracted.suffix,
        "base_domain": base_domain,
    }


# ============================================================
# SAFE DNS / TLS CHECKS
# ============================================================

def safe_public_addresses(hostname: str, port: int) -> list:
    try:
        results = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )
    except (socket.gaierror, OSError):
        return []

    addresses = set()

    for result in results:
        address = result[4][0].split("%")[0]

        try:
            parsed_ip = ipaddress.ip_address(address)
        except ValueError:
            return []

        if not parsed_ip.is_global:
            return []

        addresses.add(address)

    return list(addresses)


def get_certificate(hostname: str, port: int = 443) -> dict:
    """Verify a public website's TLS certificate."""

    addresses = safe_public_addresses(hostname, port)

    if not addresses:
        return {
            "status": "not_checked",
            "detail": (
                "DNS resolution failed or destination "
                "is not a public IP address."
            ),
        }

    context = ssl.create_default_context(
        cafile=certifi.where()
    )

    last_error = "Certificate connection failed."

    for address in addresses:
        try:
            with socket.create_connection(
                (address, port),
                timeout=NETWORK_TIMEOUT,
            ) as raw_socket:

                with context.wrap_socket(
                    raw_socket,
                    server_hostname=hostname,
                ) as tls_socket:
                    cert = tls_socket.getpeercert()

            if not cert:
                last_error = "No certificate details returned."
                continue

            not_before = datetime.strptime(
                cert["notBefore"],
                "%b %d %H:%M:%S %Y %Z",
            ).replace(tzinfo=timezone.utc)

            not_after = datetime.strptime(
                cert["notAfter"],
                "%b %d %H:%M:%S %Y %Z",
            ).replace(tzinfo=timezone.utc)

            now = datetime.now(timezone.utc)
            valid_now = not_before <= now <= not_after

            issuer_parts = [
                f"{key}={value}"
                for group in cert.get("issuer", ())
                for key, value in group
            ]

            return {
                "status": "valid" if valid_now else "invalid",
                "issuer": ", ".join(issuer_parts) or "Unavailable",
                "issued": not_before.isoformat(),
                "expires": not_after.isoformat(),
                "certificate_age_days": max(
                    0, (now - not_before).days
                ),
                "days_until_expiry": (not_after - now).days,
                "valid_now": valid_now,
                "detail": (
                    "TLS certificate verified successfully."
                    if valid_now
                    else "Certificate is outside its validity dates."
                ),
            }

        except ssl.SSLCertVerificationError as exc:
            last_error = str(exc)[:200]
            verify_code = getattr(exc, "verify_code", None)

            if verify_code in {9, 10, 62}:
                return {
                    "status": "invalid",
                    "detail": (
                        "TLS certificate validity or hostname "
                        "verification failed: " + last_error
                    ),
                }

            return {
                "status": "not_checked",
                "detail": (
                    "Certificate trust verification could not "
                    "be completed: " + last_error
                ),
            }

        except (
            OSError,
            ssl.SSLError,
            ValueError,
            KeyError,
        ) as exc:
            last_error = str(exc)[:200]

    return {
        "status": "not_checked",
        "detail": last_error,
    }


# ============================================================
# DOMAIN REGISTRATION LOOKUP
# ============================================================

def rdap_lookup(hostname: str) -> dict:
    if is_ip_address(hostname) or "." not in hostname:
        return {
            "status": "not_checked",
            "detail": "A registrable domain is required.",
        }

    domain = get_domain_parts(hostname)["base_domain"]

    endpoint = (
        "https://rdap.org/domain/"
        + urllib.parse.quote(domain, safe=".-")
    )

    request = urllib.request.Request(
        endpoint,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": "PhishingDetectionCapstone/2.3.1",
        },
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=NETWORK_TIMEOUT,
        ) as response:

            if response.status != 200:
                raise ValueError(
                    "RDAP returned a non-success response."
                )

            data = json.loads(
                response.read(1_000_000).decode("utf-8")
            )

        registration_date = None
        registrar = None
        organization = None

        for event in data.get("events", []):
            if event.get("eventAction", "").lower() in {
                "registration", "registered"
            }:
                try:
                    registration_date = datetime.fromisoformat(
                        event["eventDate"].replace("Z", "+00:00")
                    )
                    break
                except (KeyError, ValueError):
                    pass

        for entity in data.get("entities", []):
            roles = [
                role.lower()
                for role in entity.get("roles", [])
            ]

            vcard = entity.get("vcardArray", [])
            name = None

            if len(vcard) > 1:
                for item in vcard[1]:
                    if len(item) >= 4 and item[0] in {"fn", "org"}:
                        value = item[3]

                        if isinstance(value, list):
                            value = " ".join(
                                str(v) for v in value
                            )

                        if value:
                            name = str(value)
                            break

            if "registrar" in roles and name and not registrar:
                registrar = name

            if "registrant" in roles and name and not organization:
                organization = name

        age_days = None

        if registration_date:
            if registration_date.tzinfo is None:
                registration_date = registration_date.replace(
                    tzinfo=timezone.utc
                )

            age_days = max(
                0,
                (
                    datetime.now(timezone.utc) - registration_date
                ).days,
            )

        return {
            "status": "checked",
            "domain": data.get("ldhName", domain),
            "registration_date": (
                registration_date.isoformat()
                if registration_date else None
            ),
            "age_days": age_days,
            "registrar": registrar,
            "organization": organization,
            "detail": (
                "RDAP response received; "
                "some fields may be unavailable."
            ),
        }

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError,
        json.JSONDecodeError,
    ) as exc:
        return {
            "status": "not_checked",
            "detail": (
                f"RDAP lookup unavailable: {str(exc)[:160]}"
            ),
        }


# ============================================================
# GOOGLE SAFE BROWSING
# ============================================================

def check_google_safe_browsing(url: str) -> dict:
    if not GOOGLE_SAFE_BROWSING_API_KEY:
        return {
            "status": "not_checked",
            "detail": (
                "Google Safe Browsing API key is not configured."
            ),
        }

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find?"
        + urllib.parse.urlencode({
            "key": GOOGLE_SAFE_BROWSING_API_KEY
        })
    )

    payload = {
        "client": {
            "clientId": "phishing-detection-capstone",
            "clientVersion": "2.3.1",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    request = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=NETWORK_TIMEOUT,
        ) as response:

            result = json.loads(
                response.read(500_000).decode("utf-8")
            )

        matches = result.get("matches", [])

        if matches:
            threat_types = sorted({
                match.get("threatType", "UNKNOWN")
                for match in matches
            })

            return {
                "status": "listed",
                "matches": threat_types,
                "detail": (
                    "URL matched a Google Safe Browsing threat list."
                ),
            }

        return {
            "status": "not_listed",
            "matches": [],
            "detail": (
                "No match returned by Google Safe Browsing. "
                "This does not guarantee that the URL is safe."
            ),
        }

    
    except urllib.error.HTTPError as exc:
        try:
            error_body = exc.read(2000).decode(
                "utf-8",
                errors="replace"
            )
            error_data = json.loads(error_body)
            google_error = error_data.get(
                "error", {}
            ).get("message", error_body)
        except (ValueError, OSError):
            google_error = "Could not read Google error response."

        print(
            f"Google Safe Browsing HTTP {exc.code}: "
            f"{google_error}"
        )

        return {
            "status": "not_checked",
            "detail": (
                f"Google Safe Browsing HTTP {exc.code}. "
                "See backend terminal for the provider error."
            ),
        }



# ============================================================
# TYPOSQUATTING CHECK
# ============================================================

def check_typosquatting(hostname: str, base_domain: str) -> dict:
    if is_ip_address(hostname):
        return {
            "status": "not_checked",
            "detail": "IP addresses have no domain label to compare.",
        }

    label = base_domain.split(".")[0].lower()

    if not label:
        return {
            "status": "not_checked",
            "detail": "No domain label available.",
        }

    for brand in KNOWN_BRANDS:
        if label == brand:
            continue

        ratio = difflib.SequenceMatcher(
            None, label, brand
        ).ratio()

        if ratio >= 0.82 and abs(len(label) - len(brand)) <= 2:
            return {
                "status": "possible_match",
                "brand": brand,
                "detail": (
                    f"Domain label resembles '{brand}' "
                    f"(similarity {ratio:.0%}); verify manually."
                ),
            }

    return {
        "status": "not_detected",
        "detail": (
            "No close match found in the configured brand list. "
            "Other brands may be missing."
        ),
    }


# ============================================================
# URL ANALYSIS ENGINE
# ============================================================

def analyze_url(raw_url: str, enrich: bool = True) -> dict:
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower().strip(".")

    try:
        hostname_ascii = hostname.encode(
            "idna"
        ).decode("ascii").lower()
    except UnicodeError:
        hostname_ascii = hostname

    domain_info = get_domain_parts(hostname_ascii)

    ip_based = is_ip_address(hostname)
    is_https = parsed.scheme.lower() == "https"

    has_punycode = "xn--" in hostname_ascii
    has_unicode_hostname = any(
        ord(char) > 127 for char in hostname
    )

    # Check @ only in the authority section.
    has_at_symbol = "@" in parsed.netloc

    long_url = len(url) > 100
    excessive_length = len(url) > URL_PATTERN_LIMIT

    deep_subdomains = domain_info["subdomain_count"] >= 4
    lowered_url = url.lower()

    matched_keywords = sorted(
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in lowered_url
    )

    port = parsed.port
    unusual_port = (
        port is not None and port not in {80, 443}
    )

    is_shortener = (
        hostname_ascii in SHORTENER_DOMAINS
        or any(
            hostname_ascii.endswith("." + domain)
            for domain in SHORTENER_DOMAINS
        )
    )

    certificate = (
        get_certificate(hostname_ascii, port or 443)
        if enrich and is_https and not ip_based
        else {
            "status": "not_checked",
            "detail": (
                "Certificate check skipped or not applicable."
            ),
        }
    )

    registration = (
        rdap_lookup(hostname_ascii)
        if enrich and not ip_based
        else {
            "status": "not_checked",
            "detail": "RDAP check skipped or not applicable.",
        }
    )

    reputation = (
        check_google_safe_browsing(url)
        if enrich
        else {
            "status": "not_checked",
            "detail": "Skipped in batch mode.",
        }
    )

    typo = (
        check_typosquatting(
            hostname_ascii,
            domain_info["base_domain"],
        )
        if enrich
        else {
            "status": "not_checked",
            "detail": "Skipped in batch mode.",
        }
    )

    domain_age = registration.get("age_days")

    is_new_domain = (
        domain_age is not None
        and domain_age < NEW_DOMAIN_DAYS
    )

    signals = [
        make_signal(
            "HTTPS",
            "present" if is_https else "warning",
            (
                "HTTPS is present; it does not prove the site is safe."
                if is_https
                else "HTTP is used; traffic may not be encrypted."
            ),
        ),

        make_signal(
            "IP-based URL",
            "warning" if ip_based else "clear",
            (
                "The URL uses an IP address instead of a domain name."
                if ip_based
                else "No IP-literal hostname detected."
            ),
        ),

        make_signal(
            "Punycode / Homograph",
            (
                "warning"
                if has_punycode or has_unicode_hostname
                else "not_detected"
            ),
            (
                "Punycode or non-ASCII hostname detected; "
                "inspect look-alike characters."
                if has_punycode or has_unicode_hostname
                else "No punycode or non-ASCII hostname detected."
            ),
        ),

        make_signal(
            "At-sign in URL",
            "warning" if has_at_symbol else "clear",
            (
                "An @ character appears in the URL authority."
                if has_at_symbol
                else "No @ character detected in the URL authority."
            ),
        ),

        make_signal(
            "URL length",
            "warning" if long_url else "clear",
            f"The URL is {len(url)} characters long.",
        ),

        make_signal(
            "Subdomain depth",
            "warning" if deep_subdomains else "clear",
            (
                f"{domain_info['subdomain_count']} "
                "subdomain label(s) estimated."
            ),
        ),

        make_signal(
            "Sensitive keywords",
            "warning" if matched_keywords else "not_detected",
            (
                "Matched: " + ", ".join(matched_keywords)
                if matched_keywords
                else "No configured sensitive keywords detected."
            ),
        ),

        make_signal(
            "URL shortener",
            "warning" if is_shortener else "not_detected",
            (
                "Hostname matches the configured shortener list."
                if is_shortener
                else "No configured URL shortener detected."
            ),
        ),

        make_signal(
            "Unusual port",
            "warning" if unusual_port else "clear",
            (
                f"The URL explicitly specifies port {port}."
                if unusual_port
                else "No unusual explicit port detected."
            ),
        ),

        make_signal(
            "Domain age",
            (
                "warning" if is_new_domain
                else (
                    "checked"
                    if domain_age is not None
                    else "not_checked"
                )
            ),
            (
                f"Domain registered approximately {domain_age} days ago."
                if domain_age is not None
                else registration.get(
                    "detail",
                    "Registration age unavailable."
                )
            ),
        ),

        make_signal(
            "Registrar",
            (
                "checked"
                if registration.get("registrar")
                else "not_checked"
            ),
            (
                registration.get("registrar")
                or "Registrar data unavailable."
            ),
        ),

        make_signal(
            "Organization",
            (
                "checked"
                if registration.get("organization")
                else "not_checked"
            ),
            (
                registration.get("organization")
                or "Registrant organization unavailable or privacy-redacted."
            ),
        ),

        make_signal(
            "SSL certificate details",
            (
                "clear"
                if certificate.get("status") == "valid"
                else (
                    "warning"
                    if certificate.get("status") == "invalid"
                    else "not_checked"
                )
            ),
            certificate.get(
                "detail",
                "Certificate details unavailable."
            ),
        ),

        make_signal(
            "Blacklist / reputation",
            (
                "warning"
                if reputation.get("status") == "listed"
                else (
                    "clear"
                    if reputation.get("status") == "not_listed"
                    else "not_checked"
                )
            ),
            reputation.get(
                "detail",
                "Reputation check unavailable."
            ),
        ),

        make_signal(
            "Typosquatting",
            (
                "warning"
                if typo.get("status") == "possible_match"
                else (
                    "not_detected"
                    if typo.get("status") == "not_detected"
                    else "not_checked"
                )
            ),
            typo.get(
                "detail",
                "Similarity check unavailable."
            ),
        ),
    ]

    # --------------------------------------------------------
    # RISK SCORING
    # --------------------------------------------------------

    risk_points = 0
    reasons = []

    def add_risk(points: int, reason: str):
        nonlocal risk_points
        risk_points += points
        reasons.append(reason)

    if not is_https:
        add_risk(10, "Uses HTTP rather than HTTPS")

    if ip_based:
        add_risk(20, "Uses an IP address as the hostname")

    if has_punycode or has_unicode_hostname:
        add_risk(
            15,
            "Contains a potentially deceptive internationalized hostname",
        )

    if has_at_symbol:
        add_risk(15, "Contains an @ character")

    if long_url:
        add_risk(5, "Unusually long URL")

    if deep_subdomains:
        add_risk(10, "Has many subdomain labels")

    if matched_keywords:
        add_risk(
            min(15, 3 * len(matched_keywords)),
            "Contains sensitive keywords",
        )

    if is_shortener:
        add_risk(10, "Uses a known URL-shortener domain")

    if unusual_port:
        add_risk(5, "Uses an unusual explicit port")

    if is_new_domain:
        add_risk(
            15,
            "Domain registration is less than 30 days old",
        )

    if typo.get("status") == "possible_match":
        add_risk(
            20,
            "Domain resembles a configured brand",
        )

    if reputation.get("status") == "listed":
        add_risk(
            50,
            "Matched a threat-intelligence list",
        )

    if certificate.get("status") == "invalid":
        add_risk(
            15,
            "TLS certificate validation failed",
        )

    risk_points = min(risk_points, 100)

    risk_level = (
        "high" if risk_points >= 50
        else "medium" if risk_points >= 25
        else "low"
    )

    # --------------------------------------------------------
    # RECOMMENDATIONS
    # --------------------------------------------------------

    recommendations = [
        (
            "Do not enter passwords, OTPs or payment details "
            "unless you independently trust the site."
        ),
        (
            "Verify the domain through the organisation's "
            "official website."
        ),
        (
            "Treat this score as a risk estimate, "
            "not a guarantee of safety."
        ),
    ]

    if not is_https:
        recommendations.append(
            "Avoid entering sensitive information because the URL uses HTTP."
        )

    if (
        ip_based
        or has_punycode
        or has_unicode_hostname
        or has_at_symbol
        or is_shortener
    ):
        recommendations.append(
            "Verify the destination carefully before opening "
            "links or downloading files."
        )

    if is_new_domain:
        recommendations.append(
            "The domain appears recently registered; verify it independently."
        )

    if typo.get("status") == "possible_match":
        recommendations.append(
            "The domain resembles a known brand. "
            "Confirm the official domain before signing in."
        )

    if reputation.get("status") == "listed":
        recommendations.append(
            "A threat-intelligence provider flagged this URL. Avoid visiting it."
        )

    if certificate.get("status") == "invalid":
        recommendations.append(
            "The TLS certificate could not be validated. "
            "Do not ignore browser warnings."
        )

    # --------------------------------------------------------
    # TECHNICAL SUMMARY
    # --------------------------------------------------------

    technical_summary = {
        "website_information": {
            "url": url,
            "hostname": hostname_ascii,
            "domain": domain_info["base_domain"],
            "domain_age": (
                f"{domain_age} days"
                if domain_age is not None
                else "Not checked"
            ),
            "registrar": (
                registration.get("registrar")
                or "Not checked"
            ),
            "organization": (
                registration.get("organization")
                or "Not verified"
            ),
            "server_ip": (
                hostname if ip_based else "Not checked"
            ),
            "subdomain_count": domain_info["subdomain_count"],
            "tld": domain_info["tld"],
            "rdap_status": registration.get(
                "status",
                "not_checked"
            ),
        },

        "ssl_certificate": {
            "status": (
                "Certificate verified"
                if certificate.get("status") == "valid"
                else certificate.get(
                    "detail",
                    "Not checked"
                )
            ),
            "issuer": certificate.get(
                "issuer",
                "Not checked"
            ),
            "issued": certificate.get(
                "issued",
                "Not checked"
            ),
            "expires": certificate.get(
                "expires",
                "Not checked"
            ),
            "certificate_age": (
                f"{certificate['certificate_age_days']} days"
                if "certificate_age_days" in certificate
                else "Not checked"
            ),
            "days_until_expiry": certificate.get(
                "days_until_expiry"
            ),
            "valid_now": certificate.get("valid_now"),
        },

        "threat_signals": {
            "typosquatting": typo.get(
                "status",
                "not_checked"
            ),
            "typosquatting_detail": typo.get("detail", ""),
            "blacklist": reputation.get(
                "status",
                "not_checked"
            ),
            "blacklist_detail": reputation.get("detail", ""),
            "new_domain": (
                is_new_domain
                if domain_age is not None
                else "Not checked"
            ),
            "ip_based_url": ip_based,
            "url_shortener": is_shortener,
            "homograph": (
                "Punycode detected"
                if has_punycode
                else (
                    "Unicode hostname detected"
                    if has_unicode_hostname
                    else "Not detected by basic check"
                )
            ),
        },
    }

    return {
        "success": True,
        "url": url,
        "hostname": hostname_ascii,
        "risk_score": risk_points,
        "risk_level": risk_level,
        "is_https": is_https,
        "is_ip_address": ip_based,
        "has_punycode": has_punycode,
        "has_at_symbol": has_at_symbol,
        "is_long_url": long_url,
        "url_too_long": excessive_length,
        "subdomain_count": domain_info["subdomain_count"],
        "tld": domain_info["tld"],
        "matched_keywords": matched_keywords,
        "is_url_shortener": is_shortener,
        "port": port,
        "reasons": reasons,
        "signals": signals,
        "recommendations": recommendations,
        "technical_summary": technical_summary,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "limitations": [
            (
                "URL patterns and external metadata provide indicators, "
                "not proof of maliciousness."
            ),
            "RDAP may not provide complete registration information.",
            "Typosquatting detection uses a small heuristic brand list.",
            "A URL absent from a threat list may still be malicious.",
            "Batch mode skips live metadata enrichment.",
            "This endpoint does not crawl pages or follow URL redirects.",
        ],
    }


# ============================================================
# PHONE SCANNER AND COMMUNITY REPORT DATABASE
# ============================================================

DB_PATH = Path(__file__).with_name("phone_reports.db")
DB_LOCK = Lock()

REPORT_CATEGORIES = {
    "spam": "Spam",
    "scam": "Scam",
    "not_spam": "Not Spam",
    "not_scam": "Not Scam",
}


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_phone_db():
    with DB_LOCK:
        with get_db() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS phone_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    phone_number TEXT NOT NULL,
                    category TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(phone_number, category, reason)
                )
            """)


init_phone_db()


def normalize_phone(
    phone_number: str,
    region: str | None = None,
):
    try:
        parsed = phonenumbers.parse(
            phone_number.strip(),
            region,
        )
    except phonenumbers.NumberParseException as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid phone number or country code.",
        ) from exc

    if not phonenumbers.is_possible_number(parsed):
        raise HTTPException(
            status_code=400,
            detail="Phone number length is not possible.",
        )

    if not phonenumbers.is_valid_number(parsed):
        raise HTTPException(
            status_code=400,
            detail=(
                "Phone number is not valid according "
                "to numbering metadata."
            ),
        )

    normalized = phonenumbers.format_number(
        parsed,
        phonenumbers.PhoneNumberFormat.E164,
    )

    return normalized, parsed


def get_report_summary(phone_number: str):
    with get_db() as conn:
        rows = conn.execute("""
            SELECT category, COUNT(*) AS total
            FROM phone_reports
            WHERE phone_number = ?
            GROUP BY category
        """, (phone_number,)).fetchall()

    counts = {
        category: 0
        for category in REPORT_CATEGORIES
    }

    for row in rows:
        counts[row["category"]] = row["total"]

    spam_votes = counts["spam"] + counts["scam"]
    not_spam_votes = (
        counts["not_spam"] + counts["not_scam"]
    )

    total_reports = spam_votes + not_spam_votes

    if total_reports < 3:
        status = "insufficient_reports"
    elif spam_votes > not_spam_votes:
        status = "community_reported_spam_or_scam"
    elif not_spam_votes > spam_votes:
        status = "more_community_votes_not_spam"
    else:
        status = "mixed_feedback"

    return {
        "report_counts": counts,
        "spam_votes": spam_votes,
        "not_spam_votes": not_spam_votes,
        "total_reports": total_reports,
        "community_status": status,
        "verified_scam": False,
    }


@app.post("/api/scan-phone")
def scan_phone(request: PhoneScanRequest):
    normalized, parsed = normalize_phone(
        request.phone_number,
        request.region,
    )

    return {
        "success": True,
        "phone_number": normalized,
        "country_code": f"+{parsed.country_code}",
        "country": (
            geocoder.description_for_number(parsed, "en")
            or "Unknown"
        ),
        "number_valid": True,
        "operator_metadata": (
            carrier.name_for_number(parsed, "en")
            or "Unknown"
        ),
        "registered_name": None,
        "caller_name_note": (
            "Registered subscriber name is unavailable without "
            "a reliable authorized data provider."
        ),
        "operator_note": (
            "Carrier metadata may be outdated, especially "
            "for ported numbers."
        ),
        **get_report_summary(normalized),
    }


@app.post("/api/report-phone")
def report_phone(request: PhoneReportRequest):
    normalized, _ = normalize_phone(
        request.phone_number,
        request.region,
    )

    now = datetime.now(timezone.utc).isoformat()

    try:
        with DB_LOCK:
            with get_db() as conn:
                conn.execute("""
                    INSERT INTO phone_reports
                    (phone_number, category, reason, created_at)
                    VALUES (?, ?, ?, ?)
                """, (
                    normalized,
                    request.category,
                    request.reason,
                    now,
                ))

    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=409,
            detail=(
                "A report with this number, category and reason "
                "already exists. Duplicate report was not added."
            ),
        ) from exc

    return {
        "success": True,
        "message": "Community feedback saved.",
        "phone_number": normalized,
        **get_report_summary(normalized),
    }


@app.get("/api/phone-reports/{phone_number}")
def phone_reports(phone_number: str):
    normalized, _ = normalize_phone(phone_number)

    return {
        "success": True,
        "phone_number": normalized,
        **get_report_summary(normalized),
    }


# ============================================================
# API ROUTES
# ============================================================

@app.get("/")
def root():
    return {
        "success": True,
        "message": "Phishing Detection API is running.",
        "version": app.version,
        "docs": "/docs",
    }


@app.get("/api/health")
def health():
    return {
        "success": True,
        "status": "healthy",
        "service": "phishing-detection-api",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/scan-url")
def scan_url(request: URLScanRequest):
    try:
        return analyze_url(request.url, enrich=True)
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc


@app.post("/api/scan-batch")
def scan_batch(request: BatchScanRequest):
    results = []

    for raw_url in request.urls:
        try:
            results.append(
                analyze_url(raw_url, enrich=False)
            )
        except (ValueError, UnicodeError) as exc:
            results.append({
                "success": False,
                "url": raw_url,
                "error": str(exc),
            })

    successful = [
        item for item in results
        if item.get("success") is True
    ]

    return {
        "success": True,
        "total": len(results),
        "scanned": len(successful),
        "failed": len(results) - len(successful),
        "summary": {
            "high": sum(
                item.get("risk_level") == "high"
                for item in successful
            ),
            "medium": sum(
                item.get("risk_level") == "medium"
                for item in successful
            ),
            "low": sum(
                item.get("risk_level") == "low"
                for item in successful
            ),
        },
        "results": results,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "note": (
            "Batch mode uses URL heuristics only. Live RDAP, TLS, "
            "typosquatting and reputation checks are skipped."
        ),
    }


@app.post("/api/scan-message")
def scan_message(request: EmailScanRequest):
    try:
        result = analyze_message(
            text=request.text,
            subject=request.subject,
            sender=request.sender,
        )

        phishing = result.setdefault("phishing", {})
        phishing.setdefault("categories", [])
        phishing.setdefault("smishing_indicators", [])
        phishing.setdefault("social_media_indicators", [])
        phishing.setdefault("vishing_indicators", [])

        return result

    except Exception as exc:
        print(
            f"Message analysis failed: {type(exc).__name__}: {exc}"
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Message analysis failed. Check the backend terminal."
            ),
        ) from exc



# ============================================================
# FILE & ATTACHMENT SCANNER
# ============================================================

import hashlib
import io
import re
import zipfile

from pathlib import PurePosixPath
from fastapi import UploadFile, File, HTTPException


MAX_FILE_SIZE = 20 * 1024 * 1024  # 20 MB

SUPPORTED_FILE_TYPES = {
    ".txt",
    ".pdf",
    ".docx",
    ".zip",
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1",
    ".vbs", ".js", ".jse", ".scr", ".msi",
    ".com", ".hta", ".jar", ".sh"
}

# Strong suspicious command patterns.
# These are indicators, not proof that a file is malware.
SUSPICIOUS_TEXT_PATTERNS = {
    "Encoded PowerShell command": re.compile(
        r"powershell(?:\.exe)?\s+.{0,30}-(?:enc|encodedcommand)\b",
        re.IGNORECASE
    ),
    "Command prompt execution": re.compile(
        r"\bcmd(?:\.exe)?\s+/c\b",
        re.IGNORECASE
    ),
    "Windows Script Host": re.compile(
        r"\bwscript\.shell\b",
        re.IGNORECASE
    ),
    "Suspicious object creation": re.compile(
        r"\bcreateobject\s*\(",
        re.IGNORECASE
    ),
    "Shell application automation": re.compile(
        r"\bshell\.application\b",
        re.IGNORECASE
    ),
    "MSHTA execution": re.compile(
        r"\bmshta(?:\.exe)?\b",
        re.IGNORECASE
    ),
    "Rundll32 execution": re.compile(
        r"\brundll32(?:\.exe)?\b",
        re.IGNORECASE
    ),
    "Regsvr32 execution": re.compile(
        r"\bregsvr32(?:\.exe)?\b",
        re.IGNORECASE
    ),
    "Base64 decoding in script": re.compile(
        r"\bfrombase64string\b",
        re.IGNORECASE
    ),
    "Memory manipulation API": re.compile(
        r"\b(?:virtualalloc|writeprocessmemory)\b",
        re.IGNORECASE
    ),
    "Remote content download": re.compile(
        r"\bdownloadstring\b",
        re.IGNORECASE
    ),
    "PowerShell expression execution": re.compile(
        r"\b(?:invoke-expression|iex)\b",
        re.IGNORECASE
    ),
}

PDF_DANGEROUS_MARKERS = [
    b"/javascript",
    b"/js",
    b"/openaction",
    b"/aa",
    b"/launch",
    b"/embeddedfile",
    b"/embeddedfiles",
    b"/richmedia",
    b"/submitform",
    b"/importdata",
]

TEXT_FILE_EXTENSIONS = {
    ".txt", ".xml", ".html", ".htm",
    ".js", ".vbs", ".ps1", ".bat", ".cmd",
    ".json", ".csv", ".rtf"
}


def _file_risk_level(score: int) -> str:
    if score >= 50:
        return "High"
    if score >= 20:
        return "Medium"
    return "Low"


def _add_file_indicator(indicators, name, points, description):
    """Add an indicator only once."""
    if any(item["name"] == name for item in indicators):
        return

    indicators.append({
        "name": name,
        "points": points,
        "description": description
    })


def _check_file_signature(filename: str, content: bytes):
    """
    Basic file-format validation.
    This does not establish that a file is safe.
    """
    extension = PurePosixPath(filename).suffix.lower()

    if extension == ".txt":
        return True, "Passed"

    if extension == ".pdf":
        valid = content.startswith(b"%PDF-")
        return valid, "Passed" if valid else "Invalid"

    if extension in {".docx", ".zip"}:
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                names = archive.namelist()

                if extension == ".docx":
                    valid = (
                        "[Content_Types].xml" in names
                        and "word/document.xml" in names
                    )
                else:
                    valid = True

                return valid, "Passed" if valid else "Invalid"

        except (zipfile.BadZipFile, OSError):
            return False, "Invalid"

    return False, "Unsupported"


def _inspect_text_content(content: bytes):
    """Check decoded text for known suspicious command patterns."""
    text_content = content.decode("utf-8", errors="ignore")

    indicators = []

    for name, pattern in SUSPICIOUS_TEXT_PATTERNS.items():
        if pattern.search(text_content):
            indicators.append(name)

    return indicators


def _inspect_pdf(content: bytes):
    """Look for potentially dangerous PDF action markers."""
    lower_content = content.lower()

    found = []

    for marker in PDF_DANGEROUS_MARKERS:
        if marker in lower_content:
            found.append(marker.decode("ascii"))

    return found


def _inspect_archive(content: bytes):
    """
    Inspect ZIP/DOCX metadata and selected text members.
    Does not execute or extract files onto disk.
    """
    results = {
        "indicators": [],
        "warnings": [],
        "text_matches": [],
    }

    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            entries = archive.infolist()

            if len(entries) > 500:
                results["warnings"].append(
                    "Archive contains an unusually large number of entries"
                )

            total_uncompressed = sum(
                item.file_size for item in entries
            )

            if total_uncompressed > 100 * 1024 * 1024:
                results["warnings"].append(
                    "Archive has a very large uncompressed size"
                )

            for item in entries:
                name = item.filename.replace("\\", "/")
                path = PurePosixPath(name)

                # Detect path traversal.
                if (
                    name.startswith("/")
                    or ".." in path.parts
                    or re.match(r"^[a-zA-Z]:", name)
                ):
                    results["indicators"].append(
                        "Archive path traversal"
                    )

                extension = path.suffix.lower()

                # Unexpected executable files in archives.
                if extension in EXECUTABLE_EXTENSIONS:
                    results["indicators"].append(
                        "Executable file inside archive"
                    )

                # Suspicious compression ratio.
                if item.file_size > 1024 * 1024 and item.compress_size > 0:
                    ratio = item.file_size / item.compress_size

                    if ratio > 100:
                        results["warnings"].append(
                            "Unusually high archive compression ratio"
                        )

                # Inspect only selected small text-based members.
                if (
                    extension in TEXT_FILE_EXTENSIONS
                    and item.file_size <= 1024 * 1024
                    and not item.is_dir()
                ):
                    try:
                        member_content = archive.read(item)
                        matches = _inspect_text_content(member_content)
                        results["text_matches"].extend(matches)
                    except Exception:
                        results["warnings"].append(
                            "Could not inspect an archive member"
                        )

                # DOCX-specific checks.
                if name.lower().startswith("word/"):
                    lower_name = name.lower()

                    if "vbaproject.bin" in lower_name:
                        results["indicators"].append(
                            "VBA macro content in document"
                        )

                    if "activex" in lower_name:
                        results["indicators"].append(
                            "ActiveX content in document"
                        )

                    if "embeddings/" in lower_name:
                        results["indicators"].append(
                            "Embedded object in document"
                        )

            return results

    except (zipfile.BadZipFile, OSError):
        results["warnings"].append(
            "Archive could not be inspected"
        )
        return results


def analyze_uploaded_file(filename: str, content: bytes):
    """
    Main file risk analysis.

    Scoring:
    - One strong suspicious command: +30
    - Each additional command: +10
    - Dangerous PDF action: +25 each, capped at +50
    - Macro/ActiveX/embedded object: +30
    - Executable in archive: +30
    - Path traversal: +50
    - Double extension: +50
    - Invalid signature: +45

    Final score is capped at 100.
    """

    indicators = []
    score = 0

    extension = PurePosixPath(filename).suffix.lower()
    lower_filename = filename.lower()

    # 1. Validate extension.
    if extension not in SUPPORTED_FILE_TYPES:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Supported: TXT, PDF, DOCX, ZIP."
        )

    # 2. File signature check.
    signature_valid, signature_status = _check_file_signature(
        filename, content
    )

    if not signature_valid:
        score += 45

        _add_file_indicator(
            indicators,
            "Invalid file signature",
            45,
            "The file content does not match its declared file type."
        )

    # 3. Double extension detection.
    parts = PurePosixPath(filename).name.lower().split(".")

    if len(parts) >= 3:
        possible_inner_extension = "." + parts[-2]

        if possible_inner_extension in (
            EXECUTABLE_EXTENSIONS | {".pdf", ".docx", ".txt", ".zip"}
        ):
            score += 50

            _add_file_indicator(
                indicators,
                "Suspicious double extension",
                50,
                "The filename contains multiple extensions."
            )

    # 4. Scan text-based files.
    if extension in TEXT_FILE_EXTENSIONS:
        text_matches = _inspect_text_content(content)

        for index, match in enumerate(text_matches):
            points = 30 if index == 0 else 10
            score += points

            _add_file_indicator(
                indicators,
                match,
                points,
                "A suspicious command or scripting pattern was found."
            )

    # 5. PDF inspection.
    if extension == ".pdf":
        pdf_matches = _inspect_pdf(content)

        pdf_score = min(50, len(pdf_matches) * 25)

        if pdf_matches:
            score += pdf_score

            _add_file_indicator(
                indicators,
                "Potentially dangerous PDF actions",
                pdf_score,
                "The PDF contains potentially risky action markers: "
                + ", ".join(pdf_matches)
            )

    # 6. ZIP/DOCX inspection.
    if extension in {".zip", ".docx"} and signature_valid:
        archive_result = _inspect_archive(content)

        archive_indicators = set(archive_result["indicators"])

        if "Archive path traversal" in archive_indicators:
            score += 50

            _add_file_indicator(
                indicators,
                "Archive path traversal",
                50,
                "An archive entry attempts to reference a path outside "
                "the intended extraction directory."
            )

        if "Executable file inside archive" in archive_indicators:
            score += 30

            _add_file_indicator(
                indicators,
                "Executable file inside archive",
                30,
                "An executable file is present inside the archive."
            )

        for macro_indicator in (
            "VBA macro content in document",
            "ActiveX content in document",
            "Embedded object in document",
        ):
            if macro_indicator in archive_indicators:
                score += 30

                _add_file_indicator(
                    indicators,
                    macro_indicator,
                    30,
                    "The document contains potentially risky embedded content."
                )

        # Inspect suspicious commands found inside archive text files.
        archive_text_matches = list(
            dict.fromkeys(archive_result["text_matches"])
        )

        for index, match in enumerate(archive_text_matches):
            points = 30 if index == 0 else 10
            score += points

            _add_file_indicator(
                indicators,
                match,
                points,
                "A suspicious command was found in an archive member."
            )

        if archive_result["warnings"]:
            warning_text = "; ".join(
                dict.fromkeys(archive_result["warnings"])
            )

            score += 15

            _add_file_indicator(
                indicators,
                "Archive inspection warning",
                15,
                warning_text
            )

    # 7. Final score.
    score = min(score, 100)
    risk_level = _file_risk_level(score)

    # No indicators found.
    if not indicators:
        indicators.append({
            "name": "No known suspicious indicators detected",
            "points": 0,
            "description": (
                "No configured suspicious patterns were found. "
                "This does not guarantee that the file is safe."
            )
        })

    # 8. SHA-256.
    sha256_hash = hashlib.sha256(content).hexdigest()

    # 9. Response.
    return {
        "success": True,
        "file_name": filename,
        "file_size": len(content),
        "file_type": extension.replace(".", "").upper(),
        "risk": f"{risk_level} Risk",
        "risk_level": risk_level,
        "risk_score": score,
        "indicators": indicators,
        "signature_status": signature_status,
        "antivirus_status": "Not connected",
        "threat_intelligence_status": "Not connected",
        "sha256": sha256_hash,
        "message": (
            "Heuristic analysis completed. "
            "This result is not a guarantee of file safety."
        )
    }


# ============================================================
# FILE SCAN API
# ============================================================

@app.post("/api/scan-file")
async def scan_file(file: UploadFile = File(...)):
    """
    Upload and scan a supported file.
    Maximum upload size: 20 MB.
    """

    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="File name is missing."
        )

    content = await file.read(MAX_FILE_SIZE + 1)

    if not content:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file is empty."
        )

    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="File size exceeds the 20 MB limit."
        )

    try:
        result = analyze_uploaded_file(
            file.filename,
            content
        )

        return result

    finally:
        await file.close()
