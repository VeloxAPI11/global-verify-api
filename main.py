https://github.com/VeloxAPI11/global-verify-api/edit/main/main.py
import re
import time
from collections import defaultdict
from typing import List, Optional

import dns.resolver
import httpx
import phonenumbers
from phonenumbers import carrier, geocoder
from fastapi import FastAPI, HTTPException, Header, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(
    title="VeloxAPI - Global Zero-Storage Verification API",
    description="All-in-one GDPR/CCPA zero-storage API for Email Validation, Role and Provider Intelligence, Bulk Cleaning, B2B Email Finding, E.164 Phone Carrier Lookup, and IP/VPN Shield.",
    version="3.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

RATE_LIMIT_MAX = 120
RATE_LIMIT_WINDOW = 60
request_log = defaultdict(list)

RAPIDAPI_PROXY_SECRET = os.getenv("RAPIDAPI_PROXY_SECRET", "")
CUSTOM_API_KEYS = {
    k.strip() for k in os.getenv("CUSTOM_API_KEYS", "").split(",") if k.strip()
}

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

FREE_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "icloud.com", "mail.com", "protonmail.com", "proton.me", "zoho.com",
    "yandex.com", "gmx.com", "live.com", "msn.com", "me.com",
}

DISPOSABLE_DOMAINS = {
    "mailinator.com", "10minutemail.com", "guerrillamail.com", "temp-mail.org",
    "yopmail.com", "throwawaymail.com", "getnada.com", "trashmail.com",
    "fakeinbox.com", "sharklasers.com", "dispostable.com", "tempmail.com",
    "maildrop.cc", "mohmal.com", "emailondeck.com", "mintemail.com",
}

ROLE_PREFIXES = {
    "admin", "administrator", "info", "support", "sales", "contact",
    "billing", "noreply", "no-reply", "webmaster", "postmaster", "hostmaster",
    "hr", "jobs", "careers", "marketing", "press", "media", "help",
    "office", "team", "hello", "enquiries", "inquiries", "accounts",
}

TYPO_MAP = {
    "gmial.com": "gmail.com",
    "gmai.com": "gmail.com",
    "gamil.com": "gmail.com",
    "gnail.com": "gmail.com",
    "gmail.co": "gmail.com",
    "yaho.com": "yahoo.com",
    "yahooo.com": "yahoo.com",
    "hotmal.com": "hotmail.com",
    "hotmial.com": "hotmail.com",
    "outlok.com": "outlook.com",
    "outllok.com": "outlook.com",
    "iclod.com": "icloud.com",
}


class BulkEmailRequest(BaseModel):
    emails: List[str] = Field(..., min_length=1, max_length=100)


class EmailFinderRequest(BaseModel):
    first_name: str = Field(..., min_length=1, max_length=60)
    last_name: str = Field(..., min_length=1, max_length=60)
    domain: str = Field(..., min_length=3, max_length=120)


class LeadVerifyRequest(BaseModel):
    email: Optional[str] = None
    phone: Optional[str] = None
    ip: Optional[str] = None
    def check_security_and_rate_limit(
    request: Request,
    x_rapidapi_proxy_secret: Optional[str] = None,
    x_api_key: Optional[str] = None,
):
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    request_log[client_ip] = [
        t for t in request_log[client_ip] if now - t < RATE_LIMIT_WINDOW
    ]
    if len(request_log[client_ip]) >= RATE_LIMIT_MAX:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded (120 requests/minute). Please slow down.",
        )
    request_log[client_ip].append(now)

    if RAPIDAPI_PROXY_SECRET:
        valid_proxy = x_rapidapi_proxy_secret == RAPIDAPI_PROXY_SECRET
        valid_custom = bool(x_api_key and x_api_key in CUSTOM_API_KEYS)
        if not (valid_proxy or valid_custom):
            raise HTTPException(status_code=403, detail="Unauthorized API access.")


def detect_mail_provider(mx_hosts: List[str]) -> str:
    joined = " ".join(mx_hosts).lower()
    if "google.com" in joined or "googlemail.com" in joined:
        return "Google Workspace"
    if "outlook.com" in joined or "protection.outlook" in joined:
        return "Microsoft 365"
    if "zoho.com" in joined or "zohomail" in joined:
        return "Zoho Mail"
    if "protonmail.ch" in joined or "proton.me" in joined:
        return "ProtonMail"
    if "mimecast.com" in joined:
        return "Mimecast Enterprise"
    if "pphosted.com" in joined or "proofpoint" in joined:
        return "Proofpoint Enterprise"
    if "yahoodns.net" in joined:
        return "Yahoo Mail"
    if "icloud.com" in joined or "me.com" in joined:
        return "Apple iCloud"
    if "secureserver.net" in joined:
        return "GoDaddy Mail"
    if "privateemail.com" in joined:
        return "Namecheap Private Email"
    if "park-mx" in joined or "sedoparking" in joined:
        return "Parked Domain (Inactive)"
    return "Custom / Self-Hosted MX"


def inspect_domain_dns(domain: str) -> dict:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.5
    resolver.lifetime = 2.5

    mx_hosts = []
    try:
        answers = resolver.resolve(domain, "MX")
        sorted_mx = sorted(answers, key=lambda r: r.preference)
        mx_hosts = [str(r.exchange).rstrip(".").lower() for r in sorted_mx]
    except Exception:
        mx_hosts = []

    has_spf = False
    try:
        txt_answers = resolver.resolve(domain, "TXT")
        for r in txt_answers:
            txt_val = "".join(
                part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
                for part in r.strings
            ).lower()
            if "v=spf1" in txt_val:
                has_spf = True
                break
    except Exception:
        has_spf = False

    provider = detect_mail_provider(mx_hosts) if mx_hosts else "None"
    is_parked = provider == "Parked Domain (Inactive)"

    return {
        "mx_found": len(mx_hosts) > 0 and not is_parked,
        "mx_records": mx_hosts[:3],
        "mail_provider": provider,
        "has_spf": has_spf,
        "is_parked_domain": is_parked,
    }
    def evaluate_email(raw_email: str) -> dict:
    email = raw_email.strip().lower()
    if not EMAIL_REGEX.match(email):
        return {
            "email": email,
            "valid": False,
            "quality_score": 0,
            "risk_level": "high",
            "status": "invalid_syntax",
            "did_you_mean": None,
            "is_disposable": False,
            "is_role_based": False,
            "is_free_provider": False,
            "is_corporate": False,
            "mx_found": False,
            "mail_provider": "None",
            "has_spf": False,
        }

    local_part, domain = email.split("@", 1)

    if domain in TYPO_MAP:
        corrected = f"{local_part}@{TYPO_MAP[domain]}"
        return {
            "email": email,
            "valid": False,
            "quality_score": 50,
            "risk_level": "medium",
            "status": "typo_detected",
            "did_you_mean": corrected,
            "is_disposable": False,
            "is_role_based": local_part in ROLE_PREFIXES,
            "is_free_provider": False,
            "is_corporate": False,
            "mx_found": False,
            "mail_provider": "None",
            "has_spf": False,
        }

    is_disposable = domain in DISPOSABLE_DOMAINS
    is_role_based = local_part in ROLE_PREFIXES
    is_free_provider = domain in FREE_PROVIDERS
    dns_info = inspect_domain_dns(domain)
    mx_found = dns_info["mx_found"]
    has_spf = dns_info["has_spf"]
    is_corporate = mx_found and not is_free_provider and not is_disposable

    if is_disposable:
        score = 10
        risk = "high"
        status = "disposable_email"
        valid = False
    elif not mx_found:
        score = 15
        risk = "high"
        status = "no_mx_records"
        valid = False
    else:
        score = 100
        if is_role_based:
            score -= 15
        if not has_spf:
            score -= 10
        if is_free_provider:
            score -= 5

        valid = True
        if is_role_based:
            risk = "medium"
            status = "deliverable_role_based"
        elif score >= 85:
            risk = "low"
            status = "deliverable"
        else:
            risk = "medium"
            status = "deliverable_no_spf"

    return {
        "email": email,
        "valid": valid,
        "quality_score": max(0, score),
        "risk_level": risk,
        "status": status,
        "did_you_mean": None,
        "is_disposable": is_disposable,
        "is_role_based": is_role_based,
        "is_free_provider": is_free_provider,
        "is_corporate": is_corporate,
        "mx_found": mx_found,
        "mail_provider": dns_info["mail_provider"],
        "has_spf": has_spf,
    }


@app.get("/")
def root():
    return {
        "service": "VeloxAPI",
        "version": "3.2.0",
        "privacy": "Zero-Storage (RAM-Only, GDPR/CCPA Compliant)",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health")
def health_check():
    return {"status": "healthy", "version": "3.2.0"}


@app.get("/v1/verify-email")
def verify_email(
    request: Request,
    email: str = Query(..., description="Email address to verify"),
    x_rapidapi_proxy_secret: Optional[str] = Header(None),
    x_api_key: Optional[str] = Header(None),
):
    check_security_and_rate_limit(request, x_rapidapi_proxy_secret, x_api_key)
    return evaluate_email(email)


@app.post("/v1/bulk-verify-email")
def bulk_verify_email(
    request: Request,
    payload: BulkEmailRequest,
    x_rapidapi_proxy_secret: Optional[str] = Header(None),
    x_api_key: Optional[str] = Header(None),
):
    check_security_and_rate_limit(request, x_rapidapi_proxy_secret, x_api_key)
    results = [evaluate_email(e) for e in payload.emails]
    deliverable_count = sum(1 for r in results if r["valid"])
    return {
        "total": len(results),
        "deliverable": deliverable_count,
        "undeliverable": len(results) - deliverable_count,
        "results": results,
    }


@app.post("/v1/find-email")
def find_email(
    request: Request,
    payload: EmailFinderRequest,
    x_rapidapi_proxy_secret: Optional[str] = Header(None),
    x_api_key: Optional[str] = Header(None),
):
    check_security_and_rate_limit(request, x_rapidapi_proxy_secret, x_api_key)
    first = re.sub(r"[^a-zA-Z]", "", payload.first_name).lower()
    last = re.sub(r"[^a-zA-Z]", "", payload.last_name).lower()
    domain = payload.domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]

    dns_info = inspect_domain_dns(domain)
    if not dns_info["mx_found"] or domain in DISPOSABLE_DOMAINS:
        return {
            "found": False,
            "domain": domain,
            "mx_found": False,
            "mail_provider": dns_info["mail_provider"],
            "candidates": [],
        }

    patterns = [
        f"{first}.{last}@{domain}",
        f"{first}@{domain}",
        f"{first[0]}{last}@{domain}" if first else f"{last}@{domain}",
        f"{first}{last}@{domain}",
    ]
    unique_patterns = list(dict.fromkeys(patterns))

    return {
        "found": True,
        "primary_guess": unique_patterns[0],
        "confidence": 88 if dns_info["has_spf"] else 75,
        "domain": domain,
        "mx_found": True,
        "mail_provider": dns_info["mail_provider"],
        "has_spf": dns_info["has_spf"],
        "candidates": unique_patterns,
    }


@app.get("/v1/verify-phone")
def verify_phone(
    request: Request,
    phone: str = Query(..., description="International phone number"),
    region: Optional[str] = Query(None, description="Optional 2-letter ISO country code"),
    x_rapidapi_proxy_secret: Optional[str] = Header(None),
    x_api_key: Optional[str] = Header(None),
):
    check_security_and_rate_limit(request, x_rapidapi_proxy_secret, x_api_key)
    try:
        parsed = phonenumbers.parse(phone, region.upper() if region else None)
        is_valid = phonenumbers.is_valid_number(parsed)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        country_name = geocoder.description_for_number(parsed, "en") or "Unknown"
        carrier_name = carrier.name_for_number(parsed, "en") or "Unknown"
        return {
            "valid": is_valid,
            "e164": e164,
            "country_code": parsed.country_code,
            "country": country_name,
            "carrier": carrier_name,
        }
    except Exception:
        return {
            "valid": False,
            "e164": None,
            "country_code": None,
            "country": "Invalid",
            "carrier": "Unknown",
        }


async def lookup_ip_data(ip: str) -> dict:
        url = f"https://ipwho.is{ip.strip()}"
    async with httpx.AsyncClient(timeout=4.0) as client:
        resp = await client.get(url)
        data = resp.json()

    if not data.get("success", False):
        return {
            "ip": ip,
            "valid": False,
            "risk_level": "unknown",
            "country": "Unknown",
            "isp": "Unknown",
            "is_vpn_or_proxy": False,
        }

    connection = data.get("connection", {})
    isp = connection.get("isp", "Unknown")
    org = connection.get("org", "")
    combined = f"{isp} {org}".lower()

    datacenter_keywords = [
        "amazon", "aws", "google", "microsoft", "azure", "digitalocean",
        "linode", "vultr", "ovh", "hetzner", "cloudflare", "tor", "vpn", "proxy", "hosting",
    ]
    is_datacenter = any(kw in combined for kw in datacenter_keywords)

    return {
        "ip": data.get("ip", ip),
        "valid": True,
        "risk_level": "high" if is_datacenter else "low",
        "country": data.get("country", "Unknown"),
        "country_code": data.get("country_code", ""),
        "city": data.get("city", "Unknown"),
        "isp": isp,
        "is_vpn_or_proxy": is_datacenter,
    }


@app.get("/v1/verify-ip")
async def verify_ip(
    request: Request,
    ip: str = Query(..., description="IPv4 or IPv6 address to inspect"),
    x_rapidapi_proxy_secret: Optional[str] = Header(None),
    x_api_key: Optional[str] = Header(None),
):
    check_security_and_rate_limit(request, x_rapidapi_proxy_secret, x_api_key)
    return await lookup_ip_data(ip)


@app.post("/v1/verify-lead")
async def verify_lead(
    request: Request,
    payload: LeadVerifyRequest,
    x_rapidapi_proxy_secret: Optional[str] = Header(None),
    x_api_key: Optional[str] = Header(None),
):
    check_security_and_rate_limit(request, x_rapidapi_proxy_secret, x_api_key)
    scores = []
    email_res = None
    phone_res = None
    ip_res = None

    if payload.email:
        email_res = evaluate_email(payload.email)
        scores.append(email_res["quality_score"])

    if payload.phone:
        phone_res = verify_phone(request, payload.phone, None, None, None)
        scores.append(100 if phone_res["valid"] else 10)

    if payload.ip:
        ip_res = await lookup_ip_data(payload.ip)
        if not ip_res["valid"]:
            scores.append(20)
        elif ip_res["is_vpn_or_proxy"]:
            scores.append(30)
        else:
            scores.append(100)

    if not scores:
        raise HTTPException(
            status_code=400,
            detail="Provide at least one field: email, phone, or ip.",
        )

    global_score = round(sum(scores) / len(scores))
    verdict = "approved" if global_score >= 75 else ("review" if global_score >= 45 else "rejected")

    return {
        "global_trust_score": global_score,
        "verdict": verdict,
        "email": email_res,
        "phone": phone_res,
        "ip": ip_res,
    }
    
