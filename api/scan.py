from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from datetime import datetime, timezone
from collections import defaultdict
import re
import urllib.parse

app = FastAPI()
RATE_LIMIT_DB = defaultdict(list)
FREE_LIMIT = 3

def check_rate_limit(ip: str) -> int:
    now = datetime.now(timezone.utc)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    RATE_LIMIT_DB[ip] = [ts for ts in RATE_LIMIT_DB[ip] if ts >= today_start]
    return max(0, FREE_LIMIT - len(RATE_LIMIT_DB[ip]))

def analyze_url(url: str) -> dict:
    score = 0
    reasons = []
    domain = urllib.parse.urlparse(url).netloc
    
    if re.search(r'\.(tk|ml|ga|cf|gq|xyz|top|click)$', url):
        score += 40
        reasons.append("Uses free/suspicious domain extension")
    if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
        score += 50
        reasons.append("Uses raw IP address instead of domain name")
    for brand in ['paypal', 'amazon', 'apple', 'microsoft']:
        if brand in domain and not domain.endswith(f'{brand}.com'):
            score += 35
            reasons.append(f"Impersonates {brand.title()}")
    if '@' in url:
        score += 30
        reasons.append("Contains @ symbol - credential trick")
    if not reasons:
        reasons.append("No obvious phishing patterns detected")
    
    return {"score": min(100, score), "reasons": reasons}

@app.get("/api/limit")
async def get_limit(request: Request):
    ip = request.client.host
    remaining = check_rate_limit(ip)
    return {"remaining": remaining, "limit": FREE_LIMIT}

@app.post("/api/scan")
async def scan_url(request: Request):
    ip = request.client.host
    if check_rate_limit(ip) == 0:
        raise HTTPException(status_code=429, detail="Daily limit reached")
    
    body = await request.json()
    url = body.get('url', '').strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL required")
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    RATE_LIMIT_DB[ip].append(datetime.now(timezone.utc))
    result = analyze_url(url)
    
    verdict = "SAFE" if result["score"] < 30 else "SUSPICIOUS" if result["score"] < 70 else "DANGEROUS"
    return JSONResponse({"score": result["score"], "verdict": verdict, "reasons": result["reasons"], "url": url})

handler = app

# Add this at top with other imports
from supabase import create_client, Client

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

def get_user_from_token(request: Request):
    auth = request.headers.get("Authorization")
    if not auth: return None
    try:
        supabase = create_client(SUPABASE_URL, SUPABASE_KEY)
        user = supabase.auth.get_user(auth.replace("Bearer ", ""))
        return user.user.id if user else None
    except: return None
