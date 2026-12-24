import os
import re
import time
from collections import defaultdict
import dns.resolver
import httpx
import phonenumbers
from phonenumbers import geocoder, carrier, NumberParseException
from fastapi import FastAPI, HTTPException, Header, Query, Body, Request
from pydantic import BaseModel
from typing import List, Optional

app = FastAPI(
    title="VeloxAPI Global Verification API v2.0",
    description="Enterprise-grade Bulk Email, MX/Role-Based Detection, IP/VPN Intelligence, and Global Phone Validation API.",
    version="2.0.0"
)

MASTER_SECRET_KEY = os.getenv("API_SECRET_KEY", os.getenv("API_SECRET", "VeloxSecret_2026_Shield"))
request_history = defaultdict(list)

DISPOSABLE_DOMAINS = {
    "mailinator.com", "tempmail.com", "10minutemail.com", "guerrillamail.com",
    "yopmail.com", "throwawaymail.com", "temp-mail.org", "fakeinbox.com",
    "trashmail.com", "getnada.com", "dispostable.com", "maildrop.cc"
}

FREE_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "icloud.com", "protonmail.com", "proton.me", "live.com", "msn.com",
    "yandex.com", "mail.ru", "zoho.com", "gmx.com"
}

ROLE_PREFIXES = {
    "admin", "administrator", "support", "info", "sales", "contact",
    "help", "billing", "noreply", "no-reply", "office", "hr", "jobs",
    "marketing", "press", "media", "security", "abuse", "postmaster", "webmaster"
}

MX_CACHE = {}
CACHE_TTL = 86400

def check_security(request: Request, x_api_secret: Optional[str]):
    if MASTER_SECRET_KEY and x_api_secret != MASTER_SECRET_KEY:
        raise HTTPException(status_code=401, detail="Unauthorized: Invalid x-api-secret")
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    request_history[client_ip] = [t for t in request_history[client_ip] if now - t < 60]
    if len(request_history[client_ip]) >= 60:
        raise HTTPException(status_code=429, detail="Rate limit exceeded (60 requests/min)")
    request_history[client_ip].append(now)

def get_mx_record(domain: str):
    now = time.time()
    if domain in MX_CACHE:
        cached_data, timestamp = MX_CACHE[domain]
        if now - timestamp < CACHE_TTL:
            return cached_data
    try:
        records = dns.resolver.resolve(domain, 'MX', lifetime=3.0)
        mx_host = sorted(records, key=lambda r: r.preference)[0].exchange.to_text().rstrip('.')
        result = (True, mx_host)
    except Exception:
        result = (False, None)
    MX_CACHE[domain] = (result, now)
    return result

def analyze_single_email(email: str) -> dict:
    clean_email = email.strip().lower()
    syntax_valid = bool(re.match(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$", clean_email))
    if not syntax_valid:
        return {
            "email": clean_email,
            "valid": False,
            "syntax_valid": False,
            "disposable": False,
            "role_based": False,
            "free_provider": False,
            "domain": None,
            "mail_server": None,
            "status": "invalid_syntax"
        }
    local_part, domain = clean_email.split("@", 1)
    is_disposable = domain in DISPOSABLE_DOMAINS
    is_free = domain in FREE_PROVIDERS
    is_role = local_part in ROLE_PREFIXES
    has_mx, mx_host = get_mx_record(domain)
    is_valid = syntax_valid and has_mx and not is_disposable
    status = "deliverable" if is_valid else ("disposable_blocked" if is_disposable else "no_mx_record")
    return {
        "email": clean_email,
        "valid": is_valid,
        "syntax_valid": True,
        "disposable": is_disposable,
        "role_based": is_role,
        "free_provider": is_free,
        "domain": domain,
        "mail_server": mx_host,
        "status": status
    }

class BulkEmailRequest(BaseModel):
    emails: List[str]

@app.get("/")
def home():
    return {
        "service": "VeloxAPI Global Verification API",
        "version": "2.0.0",
        "status": "online",
        "endpoints": ["/v1/verify-email", "/v1/verify-bulk", "/v1/verify-ip", "/v1/verify-phone"]
    }

@app.get("/v1/verify-email")
def verify_email(
    request: Request,
    email: str = Query(..., description="Email address to verify"),
    x_api_secret: Optional[str] = Header(None)
):
    check_security(request, x_api_secret)
    return analyze_single_email(email)

@app.post("/v1/verify-bulk")
def verify_bulk_emails(
    request: Request,
    payload: BulkEmailRequest = Body(...),
    x_api_secret: Optional[str] = Header(None)
):
    check_security(request, x_api_secret)
    if len(payload.emails) > 50:
        raise HTTPException(status_code=400, detail="Maximum 50 emails per bulk request")
    results = [analyze_single_email(e) for e in payload.emails]
    valid_count = sum(1 for r in results if r["valid"])
    return {
        "total": len(results),
        "valid_count": valid_count,
        "invalid_count": len(results) - valid_count,
        "results": results
    }

@app.get("/v1/verify-ip")
async def verify_ip(
    request: Request,
    ip: str = Query(..., description="IPv4 or IPv6 address to inspect"),
    x_api_secret: Optional[str] = Header(None)
):
    check_security(request, x_api_secret)
    url = "http://ip-api.com" + ip.strip() + "?fields=status,message,country,countryCode,regionName,city,isp,org,as,proxy,hosting,query"
    async with httpx.AsyncClient(timeout=4.0) as client:
        resp = await client.get(url)
        data = resp.json()
    if data.get("status") != "success":
        raise HTTPException(status_code=400, detail=data.get("message", "Invalid IP address"))
    return {
        "ip": data.get("query"),
        "valid": True,
        "country": data.get("country"),
        "country_code": data.get("countryCode"),
        "region": data.get("regionName"),
        "city": data.get("city"),
        "isp": data.get("isp"),
        "organization": data.get("org"),
        "is_vpn_or_proxy": bool(data.get("proxy")),
        "is_datacenter_or_hosting": bool(data.get("hosting"))
    }

@app.get("/v1/verify-phone")
def verify_phone(
    request: Request,
    phone: str = Query(..., description="Phone number with country code, e.g. +12025550100"),
    x_api_secret: Optional[str] = Header(None)
):
    check_security(request, x_api_secret)
    raw = phone.strip()
    if not raw.startswith("+"):
        raw = "+" + raw
    try:
        parsed = phonenumbers.parse(raw, None)
        is_valid = phonenumbers.is_valid_number(parsed)
        country_code = phonenumbers.region_code_for_number(parsed)
        location = geocoder.description_for_number(parsed, "en")
        sim_carrier = carrier.name_for_number(parsed, "en")
        formatted_intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        formatted_e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        return {
            "input": phone,
            "valid": is_valid,
            "e164": formatted_e164,
            "international": formatted_intl,
            "country_code": country_code,
            "location": location or None,
            "carrier": sim_carrier or None
        }
    except NumberParseException as e:
        raise HTTPException(status_code=400, detail=f"Invalid phone number format: {str(e)}")
        
