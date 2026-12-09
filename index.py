from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import os
import httpx
import asyncio

app = FastAPI(title="PhishGuard API", version="1.0.0")

# This is required for Vercel serverless
handler = app

# CORS: Add your Chrome Extension ID + frontend URL here after deploy
origins = os.getenv("CORS_ORIGINS", "*").split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str

class ScanResponse(BaseModel):
    url: str
    is_phishing: bool
    score: float
    reason: str

@app.get("/")
async def health_check():
    return {"status": "PhishGuard API Running", "version": "1.0.0"}

@app.post("/api/scan", response_model=ScanResponse)
async def scan_url(data: ScanRequest):
    """
    Main threat detection endpoint. 
    Plug your engine.js logic here or call external APIs.
    """
    api_key = os.getenv("THREAT_API_KEY")

    # Basic validation
    if not data.url.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Invalid URL format")

    # Example: Call VirusTotal or Google Safe Browsing
    # Replace this with your actual logic from engine.js
    threat_score = 0.0
    is_phishing = False
    reason = "No threats detected"

    # Example heuristic - replace with real checks
    suspicious_keywords = ["login", "verify", "account", "secure", "bank"]
    if any(word in data.url.lower() for word in suspicious_keywords):
        threat_score += 0.3

    if len(data.url) > 75:
        threat_score += 0.2

    if threat_score >= 0.5:
        is_phishing = True
        reason = "Multiple risk factors detected"

    return ScanResponse(
        url=data.url,
        is_phishing=is_phishing,
        score=round(threat_score, 2),
        reason=reason
    )

# Vercel needs this for routing
@app.get("/api/{path:path}")
async def catch_all(path: str):
    return {"error": "Endpoint not found", "path": path}
