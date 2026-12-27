# VeloxAPI v3.0 — Enterprise Email, Phone, IP/VPN & Lead Identity Trust API

**Developed & Operated by:** Toussaint Ferlando d/b/a **VeloxAPI™** (Arcahaie, Haiti)  
**Official Website & Live Sandbox:** https://veloxapi11.github.io/global-verify-api/  
**Base Production API Endpoint:** https://global-verify-api.onrender.com  

---

## Overview
**VeloxAPI v3.0™** is an all-in-one, high-speed verification and identity trust API built to stop fake signups, clean bulk email lists, discover B2B corporate emails, detect VPN/proxy traffic, and validate international phone numbers in under 300ms.

## Core Endpoints (v3.0)
1. **`GET /v1/verify-email`** — Real-time email syntax, DNS/MX mail server check, quality score (`0–100`), disposable domain blocker, role-based detection, and automatic typo correction (`gmial.com` -> `gmail.com`).
2. **`POST /v1/verify-bulk`** — High-speed batch verification for up to **100 emails** in a single API call.
3. **`GET /v1/find-email`** — B2B corporate email finder by first name, last name, and company domain.
4. **`GET /v1/verify-ip`** — IPv4/IPv6 geolocation, ISP/organization lookup, and VPN/proxy/datacenter detection.
5. **`GET /v1/verify-phone`** — Global E.164 phone number validation, country code, region, and mobile carrier identification.
6. **`POST /v1/verify-lead`** — Unified **3-in-1 Lead Identity Trust Bundle** verifying Email + Phone + IP simultaneously for a `0–100` Global Trust Score.

## Pricing & Plans
* **Free Tier:** Available on RapidAPI, Zyla API Hub, and API.market + Free browser-based CSV cleaner on our official website.
* **Starter Plan:** **$14.99/month** — 15,000 API calls
* **Business Pro Plan:** **$49.99/month** — 100,000 API calls
* **Enterprise Contract:** **$199.00/month** — 500,000 API calls + Custom MSA + 99.9% Uptime SLA (200% Credit Guarantee)
* **Direct Settlement:** Accepts **USDT (Tron TRC20: TVVVpdHwxkjSLraTyTk6RF7NiLQVaKwpPS)** with 0% marketplace fees via `veloxapi11@gmail.com`.

## Security & Legal Compliance
* **GDPR & CCPA Zero-Storage Policy:** All submitted emails, phone numbers, and IP addresses are processed strictly in volatile RAM and are never logged, stored, or shared with third parties.
* **99.9% Uptime SLA:** Backed by automated 24/7 health monitoring and a 200% double-quota credit guarantee.

## Security, Scoring Methodology & Zero-Storage Architecture
* **Deterministic Heuristic Scoring (0–100):** Our quality score combines RFC 5322 syntax validation, live DNS MX mail server resolution, disposable/role-account detection, and Levenshtein typo analysis (`gmial.com` -> `gmail.com`) without relying on black-box third-party AI models.
* **Browser Sandbox vs. Production API:** The free web demo runs lightweight client-side syntax/typo checks directly in your browser. Full live DNS MX resolution, carrier lookup, and IP/VPN intelligence execute on our production API endpoints.
* **Strict Zero-Storage & Ephemeral RAM:** No submitted emails, phone numbers, or IP payloads are ever logged or saved to disk. Ephemeral in-memory rate-limiting counters auto-purge every 60 seconds, and public domain MX status caches expire automatically.
* 
