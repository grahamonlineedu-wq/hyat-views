"""
PhishGuard FastAPI Backend for Vercel + Neon Postgres
"""
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
import os
import httpx
import base64
import asyncpg
from contextlib import asynccontextmanager
from datetime import datetime

# Database pool
db_pool = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: create DB pool
    global db_pool
    database_url = os.getenv("DATABASE_URL")
    if database_url:
        db_pool = await asyncpg.create_pool(database_url, min_size=1, max_size=10)
        # Create table if not exists
        async with db_pool.acquire() as conn:
            await conn.execute('''
                CREATE TABLE IF NOT EXISTS scans (
                    id SERIAL PRIMARY KEY,
                    url TEXT NOT NULL,
                    is_phishing BOOLEAN NOT NULL,
                    score REAL NOT NULL,
                    reason TEXT,
                    provider TEXT,
                    scanned_at TIMESTAMP DEFAULT NOW()
                );
                CREATE INDEX IF NOT EXISTS idx_scans_url ON scans(url);
                CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at);
            ''')
    yield
    # Shutdown: close pool
    if db_pool:
        await db_pool.close()

app = FastAPI(
    title="PhishGuard API",
    version="1.1.0",
    description="Threat detection API with Neon Postgres",
    lifespan=lifespan
)

handler = app

cors_origins = os.getenv("CORS_ORIGINS", "*")
origins = [origin.strip() for origin in cors_origins.split(",")]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: HttpUrl

class ScanResponse(BaseModel):
    url: str
    is_phishing: bool
    score: float
    reason: str
    provider: str
    cached: bool = False

async def save_scan(url: str, is_phishing: bool, score: float, reason: str, provider: str):
    """Save scan result to Neon. Fails silently if DB not configured."""
    if not db_pool:
        return
    try:
        async with db_pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO scans (url, is_phishing, score, reason, provider) VALUES ($1, $2, $3, $4, $5)",
                url, is_phishing, score, reason, provider
            )
    except Exception as e:
        print(f"DB save error: {e}")  # Don't crash the API if DB fails

async def get_cached_scan(url: str) -> Optional[dict]:
    """Check if we scanned this URL in last 24h"""
    if not db_pool:
        return None
    try:
        async with db_pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM scans WHERE url = $1 AND scanned_at > NOW() - INTERVAL '24 hours' ORDER BY scanned_at DESC LIMIT 1",
                url
            )
            return dict(row) if row else None
    except Exception:
        return None

@app.get("/")
async def health_check():
    db_status = "connected" if db_pool else "not configured"
    return {
        "status": "ok",
        "message": "PhishGuard API Running",
        "version": "1.1.0",
        "database": db_status,
        "env": os.getenv("ENVIRONMENT", "production")
    }

@app.post("/api/scan", response_model=ScanResponse)
async def scan_url(data: ScanRequest):
    url_str = str(data.url)

    # Check cache first
    cached = await get_cached_scan(url_str)
    if cached:
        return ScanResponse(
            url=url_str,
            is_phishing=cached["is_phishing"],
            score=cached["score"],
            reason=cached["reason"],
            provider=cached["provider"],
            cached=True
        )

    api_key = os.getenv("THREAT_API_KEY")
    if not api_key:
        result = ScanResponse(
            url=url_str, is_phishing=False, score=0.0,
            reason="Test mode: No THREAT_API_KEY configured", provider="none"
        )
        await save_scan(url_str, False, 0.0, result.reason, "none")
        return result

    try:
        url_id = base64.urlsafe_b64encode(url_str.encode()).decode().strip("=")
        async with httpx.AsyncClient(timeout=10.0) as client:
            headers = {"x-apikey": api_key}
            vt_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            response = await client.get(vt_url, headers=headers)
            
            if response.status_code == 404:
                submit_resp = await client.post(
                    "https://www.virustotal.com/api/v3/urls",
                    headers=headers, data={"url": url_str}
                )
                if submit_resp.status_code == 200:
                    result = ScanResponse(
                        url=url_str, is_phishing=False, score=0.0,
                        reason="URL submitted for analysis. Check again in 60s", 
                        provider="virustotal"
                    )
                    await save_scan(url_str, False, 0.0, result.reason, "virustotal")
                    return result
            
            response.raise_for_status()
            result_data = response.json()
            stats = result_data["data"]["attributes"]["last_analysis_stats"]
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total = sum(stats.values())
            score = round((malicious + suspicious * 0.5) / total, 2) if total > 0 else 0.0
            is_phishing = malicious > 0 or suspicious >= 3
            reason = f"Detected by {malicious} engines as malicious, {suspicious} as suspicious"
            if not is_phishing: 
                reason = "No threats detected by VirusTotal"
            
            result = ScanResponse(
                url=url_str, is_phishing=is_phishing, score=score,
                reason=reason, provider="virustotal"
            )
            await save_scan(url_str, is_phishing, score, reason, "virustotal")
            return result

    except httpx.HTTPStatusError as e:
        raise HTTPException(status_code=502, detail=f"Threat API error: {e.response.status_code}")
    except httpx.RequestError:
        raise HTTPException(status_code=504, detail="Threat API timeout")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Internal scan error: {str(e)}")

@app.get("/api/stats")
async def get_stats():
    """Get scan statistics from Neon"""
    if not db_pool:
        return {"error": "Database not configured"}
    try:
        async with db_pool.acquire() as conn:
            total = await conn.fetchval("SELECT COUNT(*) FROM scans")
            phishing = await conn.fetchval("SELECT COUNT(*) FROM scans WHERE is_phishing = true")
            last_24h = await conn.fetchval("SELECT COUNT(*) FROM scans WHERE scanned_at > NOW() - INTERVAL '24 hours'")
            return {
                "total_scans": total,
                "phishing_detected": phishing,
                "last_24h": last_24h
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"DB error: {str(e)}")

@app.api_route("/{path:path}", methods=["GET", "POST"])
async def catch_all(path: str, request: Request):
    return {"error": "Endpoint not found", "path": f"/{path}", "method": request.method, "docs": "/docs"}
