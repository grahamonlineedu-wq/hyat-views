"""
PhishGuard FastAPI Backend for Vercel + Neon Postgres
Professional schema with UUID, indexes, triggers, analytics
"""
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
import os
import httpx
import base64
import asyncpg
import time
from contextlib import asynccontextmanager
from typing import Optional

db_pool = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    global db_pool
    database_url = os.getenv("DATABASE_URL")
    if database_url:
        db_pool = await asyncpg.create_pool(database_url, min_size=1, max_size=10, command_timeout=60)
        async with db_pool.acquire() as conn:
            await conn.execute('CREATE EXTENSION IF NOT EXISTS "uuid-ossp";')
            await conn.execute('''
                CREATE TABLE IF NOT EXISTS scans (
                    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                    url TEXT NOT NULL,
                    url_hash VARCHAR(64) GENERATED ALWAYS AS (md5(url)) STORED,
                    is_phishing BOOLEAN NOT NULL,
                    threat_score REAL NOT NULL CHECK (threat_score >= 0 AND threat_score <= 1),
                    reason TEXT,
                    provider VARCHAR(50) NOT NULL,
                    engine_version VARCHAR(20) DEFAULT '1.1.0',
                    response_time_ms INTEGER,
                    user_agent TEXT,
                    ip_address INET,
                    extension_id VARCHAR(100),
                    country_code CHAR(2),
                    scanned_at TIMESTAMPTZ DEFAULT NOW(),
                    created_at TIMESTAMPTZ DEFAULT NOW()
                );
            ''')
            await conn.execute('CREATE INDEX IF NOT EXISTS idx_scans_url_hash ON scans(url_hash);')
            await conn.execute('CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at DESC);')
            await conn.execute('CREATE INDEX IF NOT EXISTS idx_scans_is_phishing ON scans(is_phishing) WHERE is_phishing = true;')
            await conn.execute('CREATE INDEX IF NOT EXISTS idx_scans_extension_id ON scans(extension_id);')

            await conn.execute('''
                CREATE TABLE IF NOT EXISTS daily_stats (
                    date DATE PRIMARY KEY,
                    total_scans INTEGER DEFAULT 0,
                    phishing_count INTEGER DEFAULT 0,
                    unique_urls INTEGER DEFAULT 0,
                    avg_score REAL DEFAULT 0,
                    updated_at TIMESTAMPTZ DEFAULT NOW()
                );
            ''')

            await conn.execute('''
                CREATE OR REPLACE FUNCTION update_daily_stats()
                RETURNS TRIGGER AS $$
                BEGIN
                    INSERT INTO daily_stats (date, total_scans, phishing_count, unique_urls, avg_score)
                    VALUES (
                        CURRENT_DATE,
                        1,
                        CASE WHEN NEW.is_phishing THEN 1 ELSE 0 END,
                        1,
                        NEW.threat_score
                    )
                    ON CONFLICT (date) DO UPDATE SET
                        total_scans = daily_stats.total_scans + 1,
                        phishing_count = daily_stats.phishing_count + CASE WHEN NEW.is_phishing THEN 1 ELSE 0 END,
                        avg_score = (daily_stats.avg_score * daily_stats.total_scans + NEW.threat_score) / (daily_stats.total_scans + 1),
                        updated_at = NOW();
                    RETURN NEW;
                END;
                $$ LANGUAGE plpgsql;
            ''')

            await conn.execute('''
                DROP TRIGGER IF EXISTS scans_after_insert ON scans;
                CREATE TRIGGER scans_after_insert
                    AFTER INSERT ON scans
                    FOR EACH ROW
                    EXECUTE FUNCTION update_daily_stats();
            ''')
            print("Database initialized successfully")
    yield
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

async def save_scan(request: Request, url: str, is_phishing: bool, score: float, reason: str, provider: str, response_time_ms: int):
    if not db_pool: return
    try:
        extension_id = request.headers.get("x-extension-id")
        user_agent = request.headers.get("user-agent")
        ip = request.client.host if request.client else None

        async with db_pool.acquire() as conn:
            await conn.execute(
                '''INSERT INTO scans
                   (url, is_phishing, threat_score, reason, provider, response_time_ms, user_agent, ip_address, extension_id) 
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)''',
                url, is_phishing, score, reason, provider, response_time_ms, user_agent, ip, extension_id
            )
    except Exception as e:
        print(f"DB save error: {e}")

async def get_cached_scan(url: str) -> Optional[dict]:
    if not db_pool: return None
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
        "database": db_status
    }

@app.post("/api/scan", response_model=ScanResponse)
async def scan_url(data: ScanRequest, request: Request):
    start_time = time.time()
    url_str = str(data.url)

    cached = await get_cached_scan(url_str)
    if cached:
        return ScanResponse(
            url=url_str,
            is_phishing=cached["is_phishing"],
            score=cached["threat_score"],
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
        response_time_ms = int((time.time() - start_time) * 1000)
        await save_scan(request, url_str, False, 0.0, result.reason, "none", response_time_ms)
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
                    response_time_ms = int((time.time() - start_time) * 1000)
                    await save_scan(request, url_str, False, 0.0, result.reason, "virustotal", response_time_ms)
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

            response_time_ms = int((time.time() - start_time) * 1000)
            await save_scan(request, url_str, is_phishing, score, reason, "virustotal", response_time_ms)

            return ScanResponse(
                url=url_str, is_phishing=is_phishing, score=score,
                reason=reason, provider="virustotal"
            )

    except httpx.HTTPStatusError as e:
        raise HTTPException(status_code=502, detail=f"Threat API error: {e.response.status_code}")
    except httpx.RequestError:
        raise HTTPException(status_code=504, detail="Threat API timeout")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Internal scan error: {str(e)}")

@app.get("/api/stats")
async def get_stats():
    if not db_pool: return {"error": "Database not configured"}
    try:
        async with db_pool.acquire() as conn:
            total = await conn.fetchval("SELECT COUNT(*) FROM scans")
            phishing = await conn.fetchval("SELECT COUNT(*) FROM scans WHERE is_phishing = true")
            last_24h = await conn.fetchval("SELECT COUNT(*) FROM scans WHERE scanned_at > NOW() - INTERVAL '24 hours'")
            return {"total_scans": total, "phishing_detected": phishing, "last_24h": last_24h}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"DB error: {str(e)}")

@app.api_route("/{path:path}", methods=["GET", "POST"])
async def catch_all(path: str, request: Request):
    return {"error": "Endpoint not found", "path": f"/{path}", "method": request.method, "docs": "/docs"}
