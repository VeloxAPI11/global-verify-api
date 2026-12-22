import os
import re
import time
import dns.resolver
from fastapi import FastAPI, Header, HTTPException, Request
from collections import defaultdict

app = FastAPI(title="VeloxAPI Global Verification Engine", version="1.0.0")

MASTER_SECRET_KEY = os.getenv("API_SECRET_KEY", "VeloxSecret_2026_Shield")
request_history = defaultdict(list)

DISPOSABLE_DOMAINS = {
    "tempmail.com", "10minutemail.com", "guerrillamail.com",
    "mailinator.com", "yopmail.com", "throwawaymail.com", "trashmail.com",
    "temp-mail.org", "fakeinbox.com", "getnada.com"
}

def check_rate_limit(client_ip: str):
    now = time.time()
    request_history[client_ip] = [t for t in request_history[client_ip] if now - t < 60]
    if len(request_history[client_ip]) >= 60:
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again later.")
    request_history[client_ip].append(now)

@app.get("/")
def home():
    return {
        "service": "VeloxAPI Global Verification",
        "status": "online",
        "coverage": "Worldwide",
        "security": "Protected"
    }

@app.get("/v1/verify-email")
def verify_email(
    email: str,
    request: Request,
    x_api_secret: str = Header(None)
):
    if x_api_secret != MASTER_SECRET_KEY:
        raise HTTPException(status_code=403, detail="Access denied: Invalid API secret.")

    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(client_ip)

    clean_email = email.strip().lower()[:254]
    email_regex = r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$"

    if not re.match(email_regex, clean_email):
        return {
            "email": clean_email,
            "valid": False,
            "disposable": False,
            "reason": "Invalid email syntax"
        }

    domain = clean_email.split("@")[1]

    if domain in DISPOSABLE_DOMAINS:
        return {
            "email": clean_email,
            "valid": False,
            "disposable": True,
            "domain": domain,
            "reason": "Disposable email domain detected"
        }

    try:
        records = dns.resolver.resolve(domain, 'MX')
        mx_server = str(records[0].exchange).rstrip('.')
        has_mx = True
    except Exception:
        mx_server = None
        has_mx = False

    return {
        "email": clean_email,
        "valid": has_mx,
        "disposable": False,
        "domain": domain,
        "mail_server": mx_server,
        "status": "Verified" if has_mx else "Undeliverable"
    }
    
