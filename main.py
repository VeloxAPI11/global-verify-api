import os
import re
import dns.resolver
import httpx
import phonenumbers
from phonenumbers import carrier, geocoder
from typing import List, Optional
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="VeloxAPI", version="3.2.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

SECRET = os.getenv("RAPIDAPI_PROXY_SECRET", "")
KEYS = {k.strip() for k in os.getenv("CUSTOM_API_KEYS", "").split(",") if k.strip()}
FREE = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com", "proton.me", "zoho.com"}
DISP = {"mailinator.com", "10minutemail.com", "guerrillamail.com", "temp-mail.org", "yopmail.com", "getnada.com"}
ROLE = {"admin", "info", "support", "sales", "contact", "billing", "noreply", "no-reply", "hr", "team", "hello"}
TYPO = {"gmial.com": "gmail.com", "gmai.com": "gmail.com", "yaho.com": "yahoo.com", "hotmal.com": "hotmail.com", "outlok.com": "outlook.com"}

class BulkReq(BaseModel):
    emails: List[str]

class FindReq(BaseModel):
    first_name: str
    last_name: str
    domain: str

class LeadReq(BaseModel):
    email: Optional[str] = None
    phone: Optional[str] = None
    ip: Optional[str] = None

def auth(s: Optional[str], k: Optional[str]):
    if SECRET and not (s == SECRET or (k and k in KEYS)):
        raise HTTPException(403, "Unauthorized")

def dns_info(d: str) -> dict:
    r = dns.resolver.Resolver()
    r.timeout = r.lifetime = 2.5
    try:
        mx = [str(x.exchange).rstrip(".").lower() for x in sorted(r.resolve(d, "MX"), key=lambda x: x.preference)]
    except Exception:
        mx = []
    try:
        spf = any("v=spf1" in str(x).lower() for x in r.resolve(d, "TXT"))
    except Exception:
        spf = False
    j = " ".join(mx)
    prov = "Google Workspace" if "google" in j else ("Microsoft 365" if "outlook" in j else ("Zoho Mail" if "zoho" in j else ("Custom MX" if mx else "None")))
    return {"mx_found": len(mx) > 0, "mail_provider": prov, "has_spf": spf}

def check_mail(raw: str) -> dict:
    e = raw.strip().lower()
    if not re.match(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$", e):
        return {"email": e, "valid": False, "quality_score": 0, "status": "invalid_syntax"}
    loc, dom = e.split("@", 1)
    if dom in TYPO:
        return {"email": e, "valid": False, "quality_score": 50, "status": "typo_detected", "did_you_mean": f"{loc}@{TYPO[dom]}"}
    if dom in DISP:
        return {"email": e, "valid": False, "quality_score": 10, "status": "disposable_email", "is_disposable": True}
    info = dns_info(dom)
    if not info["mx_found"]:
        return {"email": e, "valid": False, "quality_score": 15, "status": "no_mx_records", **info}
    is_role = loc in ROLE
    is_free = dom in FREE
    score = 100 - (15 if is_role else 0) - (10 if not info["has_spf"] else 0) - (5 if is_free else 0)
    return {"email": e, "valid": True, "quality_score": score, "status": "deliverable", "is_role_based": is_role, "is_free_provider": is_free, "is_corporate": not is_free, **info}

@app.get("/")
def root():
    return {"service": "VeloxAPI", "version": "3.2.0", "docs": "/docs"}

@app.get("/health")
def health():
    return {"status": "healthy", "version": "3.2.0"}

@app.get("/v1/verify-email")
def v_email(email: str, x_rapidapi_proxy_secret: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
    auth(x_rapidapi_proxy_secret, x_api_key)
    return check_mail(email)

@app.post("/v1/bulk-verify-email")
def v_bulk(p: BulkReq, x_rapidapi_proxy_secret: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
    auth(x_rapidapi_proxy_secret, x_api_key)
    res = [check_mail(x) for x in p.emails]
    return {"total": len(res), "deliverable": sum(1 for r in res if r["valid"]), "results": res}

@app.post("/v1/find-email")
def f_email(p: FindReq, x_rapidapi_proxy_secret: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
    auth(x_rapidapi_proxy_secret, x_api_key)
    f = re.sub(r"[^a-z]", "", p.first_name.lower())
    l = re.sub(r"[^a-z]", "", p.last_name.lower())
    d = p.domain.strip().lower()
    info = dns_info(d)
    if not info["mx_found"]:
        return {"found": False, "domain": d, **info}
    cands = [f"{f}.{l}@{d}", f"{f}@{d}", f"{f[:1]}{l}@{d}"]
    return {"found": True, "primary_guess": cands[0], "candidates": cands, **info}

@app.get("/v1/verify-phone")
def v_phone(phone: str, region: Optional[str] = None, x_rapidapi_proxy_secret: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
    auth(x_rapidapi_proxy_secret, x_api_key)
    try:
        p = phonenumbers.parse(phone, region.upper() if region else None)
        return {"valid": phonenumbers.is_valid_number(p), "e164": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164), "country": geocoder.description_for_number(p, "en"), "carrier": carrier.name_for_number(p, "en")}
    except Exception:
        return {"valid": False}

async def get_ip(ip: str) -> dict:
    base = "https://ipwho.is" + "/"
    async with httpx.AsyncClient(timeout=4.0) as c:
        d = (await c.get(base + ip.strip())).json()
    if not d.get("success"):
        return {"ip": ip, "valid": False}
    isp = d.get("connection", {}).get("isp", "")
    vpn = any(k in isp.lower() for k in ["amazon", "aws", "google", "microsoft", "digitalocean", "ovh", "hetzner", "cloudflare", "vpn", "proxy", "hosting"])
    return {"ip": d.get("ip", ip), "valid": True, "country": d.get("country"), "isp": isp, "is_vpn_or_proxy": vpn}

@app.get("/v1/verify-ip")
async def v_ip(ip: str, x_rapidapi_proxy_secret: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
    auth(x_rapidapi_proxy_secret, x_api_key)
    return await get_ip(ip)

@app.post("/v1/verify-lead")
async def v_lead(p: LeadReq, x_rapidapi_proxy_secret: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
    auth(x_rapidapi_proxy_secret, x_api_key)
    sc, er, pr, ir = [], None, None, None
    if p.email:
        er = check_mail(p.email)
        sc.append(er["quality_score"])
    if p.phone:
        pr = v_phone(p.phone)
        sc.append(100 if pr.get("valid") else 10)
    if p.ip:
        ir = await get_ip(p.ip)
        sc.append(20 if not ir.get("valid") else (30 if ir.get("is_vpn_or_proxy") else 100))
    if not sc:
        raise HTTPException(400, "Provide email, phone, or ip")
    g = round(sum(sc) / len(sc))
    return {"global_trust_score": g, "verdict": "approved" if g >= 75 else "review", "email": er, "phone": pr, "ip": ir}
    
