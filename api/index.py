import os
import re
import ipaddress
from urllib.parse import urlparse
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI()

# CORS - allows your frontend to call API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str  # Plain string, not AnyUrl - we validate manually

class ScanResponse(BaseModel):
    url: str
    is_phishing: bool
    score: float
    reason: str
    provider: str

# FIX 1: Root endpoint - must come BEFORE catch-all
@app.get("/")
@app.get("/api")
@app.get("/api/")
async def root():
    return {"status": "ok", "message": "Hyæt Views API is running", "version": "1.0"}

# FIX 2: Health check - explicit route
@app.get("/api/health")
async def health():
    return {"status": "healthy", "service": "hyat-views"}

# FIX 3: Scan endpoint - handles google.com without https://
@app.post("/api/scan", response_model=ScanResponse)
async def scan_url(request: ScanRequest):
    url = request.url.strip()
    
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")
    
    # Auto-add https:// if missing - fixes your validation error
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    
    # Now validate
    try:
        parsed = urlparse(url)
        if not parsed.netloc or '.' not in parsed.netloc:
            raise ValueError("Invalid domain")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid URL: {str(e)}")
    
    # Check if IP address
    is_ip = False
    try:
        ipaddress.ip_address(parsed.hostname)
        is_ip = True
    except:
        pass
    
    # Heuristic scoring
    score = 0.0
    reasons = []
    
    if is_ip:
        score += 0.3
        reasons.append("Uses IP address instead of domain")
    
    suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club', '.work', '.zip']
    if any(parsed.netloc.endswith(tld) for tld in suspicious_tlds):
        score += 0.25
        reasons.append("Suspicious top-level domain")
    
    if '@' in url:
        score += 0.4
        reasons.append("Contains @ symbol")
    
    if parsed.netloc.count('.') > 3:
        score += 0.2
        reasons.append("Excessive subdomains")
    
    shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd']
    if any(s in parsed.netloc for s in shorteners):
        score += 0.15
        reasons.append("URL shortener detected")
    
    suspicious_keywords = ['login', 'verify', 'account', 'secure', 'update', 'confirm', 'banking']
    if any(kw in url.lower() for kw in suspicious_keywords):
        score += 0.1
        reasons.append("Contains sensitive keywords")
    
    if len(parsed.netloc) > 30:
        score += 0.1
        reasons.append("Unusually long domain")
    
    if 'xn--' in parsed.netloc:
        score += 0.35
        reasons.append("Punycode domain - possible homograph")
    
    score = min(score, 1.0)
    is_phishing = score >= 0.5
    reason_text = "; ".join(reasons) if reasons else "No suspicious patterns detected"
    
    return ScanResponse(
        url=url,
        is_phishing=is_phishing,
        score=round(score, 2),
        reason=reason_text,
        provider="Hyæt-Heuristic-v1"
    )

# REMOVE THE CATCH-ALL - it's breaking /api/health
# @app.api_route("/{path:path}") <-- DELETE THIS

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
