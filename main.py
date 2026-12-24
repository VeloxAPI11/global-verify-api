import os, re, time
from collections import defaultdict
import dns.resolver, httpx, phonenumbers
from phonenumbers import geocoder, carrier, NumberParseException
from fastapi import FastAPI, HTTPException, Header, Query, Body, Request
from pydantic import BaseModel
from typing import List, Optional

app = FastAPI(title="VeloxAPI Global Verification & Identity Trust API v3.0", version="3.0.0")
MASTER_SECRET_KEY = os.getenv("API_SECRET_KEY", os.getenv("API_SECRET", "VeloxSecret_2026_Shield"))
request_history = defaultdict(list)
MX_CACHE = {}

DISPOSABLE = {"mailinator.com", "tempmail.com", "10minutemail.com", "guerrillamail.com", "yopmail.com", "throwawaymail.com", "temp-mail.org", "fakeinbox.com", "trashmail.com", "getnada.com", "dispostable.com", "maildrop.cc"}
FREE_MAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "icloud.com", "protonmail.com", "proton.me", "live.com", "msn.com", "yandex.com", "mail.ru", "zoho.com", "gmx.com"}
ROLES = {"admin", "administrator", "support", "info", "sales", "contact", "help", "billing", "noreply", "no-reply", "office", "hr", "jobs", "marketing", "press", "media", "security", "abuse", "postmaster", "webmaster"}
TYPOS = {"gmial.com": "gmail.com", "gmal.com": "gmail.com", "gmai.com": "gmail.com", "gnail.com": "gmail.com", "gmail.co": "gmail.com", "yaho.com": "yahoo.com", "yahooo.com": "yahoo.com", "hotmal.com": "hotmail.com", "hotmial.com": "hotmail.com", "outlok.com": "outlook.com", "iclod.com": "icloud.com"}

def check_security(request: Request, x_api_secret: Optional[str]):
    if MASTER_SECRET_KEY and x_api_secret != MASTER_SECRET_KEY:
        raise HTTPException(status_code=401, detail="Unauthorized: Invalid x-api-secret")
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    request_history[ip] = [t for t in request_history[ip] if now - t < 60]
    if len(request_history[ip]) >= 120:
        raise HTTPException(status_code=429, detail="Rate limit exceeded (120 requests/min)")
    request_history[ip].append(now)

def get_mx(domain: str):
    now = time.time()
    if domain in MX_CACHE and now - MX_CACHE[domain][1] < 86400:
        return MX_CACHE[domain][0]
    try:
        recs = dns.resolver.resolve(domain, 'MX', lifetime=3.0)
        res = (True, sorted(recs, key=lambda r: r.preference)[0].exchange.to_text().rstrip('.'))
    except Exception:
        res = (False, None)
    MX_CACHE[domain] = (res, now)
    return res

def analyze_email(email: str) -> dict:
    clean = email.strip().lower()
    if not re.match(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$", clean):
        return {"email": clean, "valid": False, "quality_score": 0, "risk_level": "high", "did_you_mean": None, "status": "invalid_syntax"}
    local, dom = clean.split("@", 1)
    typo = TYPOS.get(dom)
    disp, free, sub = dom in DISPOSABLE, dom in FREE_MAIL, "+" in local
    base = local.split("+")[0]
    role = base in ROLES
    has_mx, mx = get_mx(dom)
    valid = has_mx and not disp and not typo
    status = "deliverable" if valid else ("typo_detected" if typo else ("disposable_blocked" if disp else "no_mx_record"))
    score = max(0, min(100, 100 - (0 if has_mx else 70) - (85 if disp else 0) - (50 if typo else 0) - (15 if role else 0) - (15 if sub else 0) - (5 if free else 0) - (10 if len(base) <= 2 else 0)))
    risk = "low" if score >= 75 else ("medium" if score >= 45 else "high")
    return {"email": clean, "valid": valid, "quality_score": score, "risk_level": risk, "did_you_mean": f"{local}@{typo}" if typo else None, "syntax_valid": True, "disposable": disp, "role_based": role, "free_provider": free, "sub_addressing": sub, "domain": dom, "mail_server": mx, "status": status}

class BulkReq(BaseModel):
    emails: List[str]

class LeadReq(BaseModel):
    email: Optional[str] = None
    phone: Optional[str] = None
    ip: Optional[str] = None

@app.get("/")
def home():
    return {"service": "VeloxAPI Global Verification & Identity Trust API", "version": "3.0.0", "status": "online", "gdpr_compliance": "Zero-Storage Policy", "endpoints": ["/v1/verify-email", "/v1/verify-bulk", "/v1/find-email", "/v1/verify-ip", "/v1/verify-phone", "/v1/verify-lead"]}

@app.get("/v1/verify-email")
def verify_email(request: Request, email: str = Query(...), x_api_secret: Optional[str] = Header(None)):
    check_security(request, x_api_secret)
    return analyze_email(email)

@app.post("/v1/verify-bulk")
def verify_bulk(request: Request, payload: BulkReq = Body(...), x_api_secret: Optional[str] = Header(None)):
    check_security(request, x_api_secret)
    if len(payload.emails) > 100:
        raise HTTPException(status_code=400, detail="Maximum 100 emails per bulk request")
    res = [analyze_email(e) for e in payload.emails]
    vc = sum(1 for r in res if r["valid"])
    return {"total": len(res), "valid_count": vc, "invalid_count": len(res) - vc, "results": res}

@app.get("/v1/find-email")
def find_email(request: Request, first_name: str = Query(...), last_name: str = Query(...), domain: str = Query(...), x_api_secret: Optional[str] = Header(None)):
    check_security(request, x_api_secret)
    fn = re.sub(r"[^a-z0-9]", "", first_name.strip().lower())
    ln = re.sub(r"[^a-z0-9]", "", last_name.strip().lower())
    dom = domain.strip().lower().replace("https://", "").replace("http://", "").replace("www.", "").split("/")[0]
    if not fn or not ln or "." not in dom:
        raise HTTPException(status_code=400, detail="Provide valid first_name, last_name, and domain")
    has_mx, mx = get_mx(dom)
    pats = [{"email": f"{fn}.{ln}@{dom}", "pattern": "first.last", "confidence": 92 if has_mx else 15}, {"email": f"{fn}@{dom}", "pattern": "first", "confidence": 85 if has_mx else 10}, {"email": f"{fn[0]}{ln}@{dom}", "pattern": "flast", "confidence": 80 if has_mx else 10}, {"email": f"{fn}_{ln}@{dom}", "pattern": "first_last", "confidence": 65 if has_mx else 5}]
    return {"domain": dom, "domain_accepts_email": has_mx, "mail_server": mx, "best_guess": pats[0]["email"] if has_mx else None, "candidates": pats}

async def inspect_ip(ip: str) -> dict:
    url = "http://ip-api.com" + "json/" + ip.strip() + "?fields=status,message,country,countryCode,regionName,city,isp,org,proxy,hosting,query"
    async with httpx.AsyncClient(timeout=4.0) as client:
        data = (await client.get(url)).json()
    if data.get("status") != "success":
        raise HTTPException(status_code=400, detail=data.get("message", "Invalid IP address"))
    proxy, host = bool(data.get("proxy")), bool(data.get("hosting"))
    return {"ip": data.get("query"), "valid": True, "country": data.get("country"), "country_code": data.get("countryCode"), "region": data.get("regionName"), "city": data.get("city"), "isp": data.get("isp"), "organization": data.get("org"), "is_vpn_or_proxy": proxy, "is_datacenter_or_hosting": host, "risk_level": "high" if (proxy or host) else "low"}

@app.get("/v1/verify-ip")
async def verify_ip(request: Request, ip: str = Query(...), x_api_secret: Optional[str] = Header(None)):
    check_security(request, x_api_secret)
    return await inspect_ip(ip)

def inspect_phone(phone: str) -> dict:
    raw = phone.strip() if phone.strip().startswith("+") else "+" + phone.strip()
    try:
        p = phonenumbers.parse(raw, None)
        return {"input": phone, "valid": phonenumbers.is_valid_number(p), "e164": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164), "international": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.INTERNATIONAL), "country_code": phonenumbers.region_code_for_number(p), "location": geocoder.description_for_number(p, "en") or None, "carrier": carrier.name_for_number(p, "en") or None}
    except NumberParseException as e:
        raise HTTPException(status_code=400, detail=f"Invalid phone number: {str(e)}")

@app.get("/v1/verify-phone")
def verify_phone(request: Request, phone: str = Query(..., description="e.g. +12025550100"), x_api_secret: Optional[str] = Header(None)):
    check_security(request, x_api_secret)
    return inspect_phone(phone)

@app.post("/v1/verify-lead")
async def verify_lead(request: Request, payload: LeadReq = Body(...), x_api_secret: Optional[str] = Header(None)):
    check_security(request, x_api_secret)
    if not payload.email and not payload.phone and not payload.ip:
        raise HTTPException(status_code=400, detail="Provide at least one field: email, phone, or ip")
    scores, em, ph, ipd = [], None, None, None
    if payload.email:
        em = analyze_email(payload.email)
        scores.append(em["quality_score"])
    if payload.phone:
        ph = inspect_phone(payload.phone)
        scores.append(100 if ph["valid"] else 10)
    if payload.ip:
        ipd = await inspect_ip(payload.ip)
        scores.append(30 if (ipd["is_vpn_or_proxy"] or ipd["is_datacenter_or_hosting"]) else 100)
    trust = round(sum(scores) / len(scores))
    return {"global_trust_score": trust, "verdict": "approved" if trust >= 75 else ("review" if trust >= 45 else "blocked"), "email_analysis": em, "phone_analysis": ph, "ip_analysis": ipd}
    
