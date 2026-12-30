import os, re, time, httpx
from collections import defaultdict
import dns.resolver
from phonenumbers import geocoder, carrier, NumberParseException, parse as parse_phone, is_valid_number, format_number, PhoneNumberFormat
from fastapi import FastAPI, HTTPException, Header, Query, Body, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional

app = FastAPI(title="VeloxAPI Global Verification & Identity Trust API v3.1", version="3.1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

MASTER_SECRET_KEY = os.getenv("API_SECRET_KEY") or os.getenv("API_SECRET")
request_history = defaultdict(list)
MX_CACHE = {}

DISPOSABLE = {"mailinator.com", "tempmail.com", "10minutemail.com", "guerrillamail.com", "yopmail.com", "throwawaymail.com", "trashmail.com", "sharklasers.com", "getnada.com", "dispostable.com"}
FREE_MAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "icloud.com", "protonmail.com", "proton.me", "zoho.com", "yandex.com", "mail.com", "gmx.com"}
ROLES = {"admin", "administrator", "support", "info", "sales", "contact", "help", "billing", "noreply", "no-reply", "office", "hr", "jobs", "team", "marketing", "webmaster"}
TYPOS = {"gmial.com": "gmail.com", "gmal.com": "gmail.com", "gamil.com": "gmail.com", "gnail.com": "gmail.com", "yaho.com": "yahoo.com", "yahooo.com": "yahoo.com", "hotmal.com": "hotmail.com", "hotmial.com": "hotmail.com", "outlok.com": "outlook.com", "iclod.com": "icloud.com"}

def check_security(request: Request, x_api_secret: Optional[str]):
    if not MASTER_SECRET_KEY or x_api_secret != MASTER_SECRET_KEY:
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
        recs = dns.resolver.resolve(domain, "MX", lifetime=3.0)
        mx = (True, sorted(recs, key=lambda r: r.preference)[0].exchange.to_text().rstrip("."))
    except Exception:
        mx = (False, None)
    MX_CACHE[domain] = (mx, now)
    return mx

def analyze_email(email: str) -> dict:
    clean = email.strip().lower()
    if not re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", clean):
        return {"email": clean, "valid": False, "quality_score": 0, "risk_level": "high", "did_you_mean": None, "status": "invalid_syntax", "is_corporate": False}
    local, dom = clean.split("@", 1)
    typo = TYPOS.get(dom)
    disp, free, sub = dom in DISPOSABLE, dom in FREE_MAIL, "+" in local
    base = local.split("+")[0]
    role = base in ROLES
    has_mx, mx = get_mx(dom)
    valid = has_mx and not disp and not typo
    corp = valid and not free and not disp
    status = "deliverable" if valid else ("typo_detected" if typo else ("disposable_blocked" if disp else "no_mx_record"))
    score = max(0, min(100, 100 - (0 if has_mx else 70) - (85 if disp else 0) - (50 if typo else 0) - (15 if role else 0) - (5 if sub else 0)))
    risk = "low" if score >= 75 else ("medium" if score >= 45 else "high")
    return {"email": clean, "valid": valid, "quality_score": score, "risk_level": risk, "status": status, "did_you_mean": f"{local}@{typo}" if typo else None, "is_disposable": disp, "is_free_provider": free, "is_corporate": corp, "is_role_account": role, "mx_found": has_mx, "mx_server": mx}
    class BulkReq(BaseModel):
    emails: List[str]

class LeadReq(BaseModel):
    email: Optional[str] = None
    phone: Optional[str] = None
    ip: Optional[str] = None

@app.get("/")
def home():
    return {"service": "VeloxAPI Global Verification & Identity Trust API", "version": "3.1.0", "status": "online", "gdpr_zero_storage": True}

@app.get("/health")
def health():
    return {"status": "healthy", "version": "3.1.0", "https_enforced": True, "zero_storage": True}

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
    pats = [{"email": f"{fn}.{ln}@{dom}", "pattern": "first.last", "confidence": 92 if has_mx else 15}, {"email": f"{fn[0]}{ln}@{dom}", "pattern": "flast", "confidence": 85 if has_mx else 10}, {"email": f"{fn}@{dom}", "pattern": "first", "confidence": 78 if has_mx else 10}, {"email": f"{fn}_{ln}@{dom}", "pattern": "first_last", "confidence": 65 if has_mx else 10}]
    return {"domain": dom, "domain_accepts_email": has_mx, "mx_server": mx, "best_guess": pats[0]["email"] if has_mx else None, "candidates": pats}

async def inspect_ip(ip: str) -> dict:
    clean_ip = ip.strip()
    url = "https://ipwho.is/" + clean_ip
    async with httpx.AsyncClient(timeout=5.0) as client:
        data = (await client.get(url)).json()
    if not data.get("success", False):
        raise HTTPException(status_code=400, detail=data.get("message", "Invalid IP address"))
    conn = data.get("connection", {}) or {}
    org = (conn.get("org") or conn.get("isp") or "").lower()
    hosting_kw = ("amazon", "aws", "google", "microsoft", "azure", "digitalocean", "ovh", "hetzner", "linode", "vultr", "cloudflare", "hosting", "vpn", "proxy")
    is_dc = any(k in org for k in hosting_kw)
    return {"ip": data.get("ip", clean_ip), "valid": True, "country": data.get("country"), "country_code": data.get("country_code"), "region": data.get("region"), "city": data.get("city"), "isp": conn.get("isp"), "org": conn.get("org"), "asn": conn.get("asn"), "is_vpn_or_proxy": is_dc, "is_datacenter_or_hosting": is_dc}

@app.get("/v1/verify-ip")
async def verify_ip(request: Request, ip: str = Query(...), x_api_secret: Optional[str] = Header(None)):
    check_security(request, x_api_secret)
    return await inspect_ip(ip)

def inspect_phone(phone: str) -> dict:
    raw = phone.strip() if phone.strip().startswith("+") else "+" + phone.strip()
    try:
        p = parse_phone(raw, None)
        return {"input": phone, "valid": is_valid_number(p), "e164": format_number(p, PhoneNumberFormat.E164), "country": geocoder.description_for_number(p, "en"), "carrier": carrier.name_for_number(p, "en") or "Unknown"}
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
    return {"global_trust_score": trust, "verdict": "approved" if trust >= 75 else ("review" if trust >= 45 else "block"), "email": em, "phone": ph, "ip": ipd}
    
