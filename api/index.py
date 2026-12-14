import os
import ipaddress
from urllib.parse import urlparse
from fastapi import FastAPI, HTTPException, Request, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from collections import defaultdict
from datetime import datetime, timedelta

app = FastAPI(title="Hyæt Views API", version="1.1")

# CORS - restrict to your domain in production
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://hyat-views.vercel.app", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Simple in-memory rate limiting - replace with Redis/Upstash for production
usage_tracker = defaultdict(list)
FREE_TIER_LIMIT = 3  # 3 scans per day per IP

# Load paid API keys from env var: API_KEYS=key1,key2,key3
PAID_API_KEYS = set(os.getenv("API_KEYS", "").split(",")) if os.getenv("API_KEYS") else set()

class ScanRequest(BaseModel):
    url: str

class ScanResponse(BaseModel):
    url: str
    is_phishing: bool
    score: float
    reason: str
    provider: str
    remaining: int  # scans left today

def check_rate_limit(ip: str, api_key: str = None) -> int:
    """Returns remaining scans. Raises 429 if limit exceeded."""
    # Paid users bypass rate limit
    if api_key and api_key in PAID_API_KEYS:
        return 999999
    
    now = datetime.now()
    # Remove entries older than 24h
    usage_tracker[ip] = [t for t in usage_tracker[ip] if now - t < timedelta(days=1)]
    
    used = len(usage_tracker[ip])
    remaining = FREE_TIER_LIMIT - used
    
    if remaining <= 0:
        raise HTTPException(
            status_code=429,
            detail={
                "error": "Rate limit exceeded",
                "message": f"Free tier: {FREE_TIER_LIMIT} scans per day. Upgrade for unlimited access.",
                "upgrade_url": "https://hyat-views.vercel.app/pricing",
                "limit": FREE_TIER_LIMIT,
                "reset_in_hours": 24
            }
        )
    
    usage_tracker[ip].append(now)
    return remaining - 1

@app.get("/")
@app.get("/api")
@app.get("/api/")
async def root():
    return {"status": "ok", "message": "Hyæt Views API is running", "version": "1.1", "free_limit": f"{FREE_TIER_LIMIT}/day"}

@app.get("/api/health")
async def health():
    return {"status": "healthy", "service": "hyat-views", "free_limit": FREE_TIER_LIMIT}

@app.post("/api/scan", response_model=ScanResponse)
async def scan_url(request: ScanRequest, http_request: Request, x_api_key: str = Header(None)):
    url = request.url.strip()
    
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")
    
    # Get client IP for rate limiting
    client_ip = http_request.client.host
    if "x-forwarded-for" in http_request.headers:
        client_ip = http_request.headers["x-forwarded-for"].split(",")[0].strip()
    
    # Check rate limit - returns remaining scans or raises 429
    remaining = check_rate_limit(client_ip, x_api_key)
    
    # Auto-add https:// if missing
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    
    # Validate URL
    try:
        parsed = urlparse(url)
        if not parsed.netloc or '.' not in parsed.netloc:
            raise ValueError("Invalid domain")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid URL: {str(e)}")
    
    # Heuristic scoring
    score = 0.0
    reasons = []
    
    # Check if IP address
    try:
        ipaddress.ip_address(parsed.hostname)
        score += 0.3
        reasons.append("Uses IP address instead of domain")
    except:
        pass
    
    suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club', '.work', '.zip', '.mov']
    if any(parsed.netloc.endswith(tld) for tld in suspicious_tlds):
        score += 0.25
        reasons.append("Suspicious top-level domain")
    
    if '@' in url:
        score += 0.4
        reasons.append("Contains @ symbol - possible credential phishing")
    
    if parsed.netloc.count('.') > 3:
        score += 0.2
        reasons.append("Excessive subdomains")
    
    shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly']
    if any(s in parsed.netloc for s in shorteners):
        score += 0.15
        reasons.append("URL shortener detected")
    
    suspicious_keywords = ['login', 'verify', 'account', 'secure', 'update', 'confirm', 'banking', 'paypal', 'signin']
    if any(kw in url.lower() for kw in suspicious_keywords):
        score += 0.1
        reasons.append("Contains sensitive keywords")
    
    if len(parsed.netloc) > 30:
        score += 0.1
        reasons.append("Unusually long domain")
    
    if 'xn--' in parsed.netloc:
        score += 0.35
        reasons.append("Punycode domain - possible homograph attack")
    
    # HTTPS check - no SSL is suspicious
    if url.startswith("http://"):
        score += 0.2
        reasons.append("No HTTPS encryption")
    
    score = min(score, 1.0)
    is_phishing = score >= 0.5
    reason_text = "; ".join(reasons) if reasons else "No suspicious patterns detected"
    
    return ScanResponse(
        url=url,
        is_phishing=is_phishing,
        score=round(score, 2),
        reason=reason_text,
        provider="Hyæt-Heuristic-v1",
        remaining=remaining
    )

@app.get("/api/usage")
async def get_usage(request: Request, x_api_key: str = Header(None)):
    """Check your current usage"""
    if x_api_key and x_api_key in PAID_API_KEYS:
        return {"tier": "paid", "limit": "unlimited", "remaining": "unlimited"}
    
    client_ip = request.client.host
    if "x-forwarded-for" in request.headers:
        client_ip = request.headers["x-forwarded-for"].split(",")[0].strip()
    
    now = datetime.now()
    usage_tracker[client_ip] = [t for t in usage_tracker[client_ip] if now - t < timedelta(days=1)]
    used = len(usage_tracker[client_ip])
    
    return {
        "tier": "free",
        "limit": FREE_TIER_LIMIT,
        "used": used,
        "remaining": FREE_TIER_LIMIT - used,
        "resets_in_hours": 24
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
