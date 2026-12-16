import os
import stripe
import secrets
from fastapi import FastAPI, Request, Header, HTTPException
from fastapi.responses import JSONResponse

app = FastAPI()

# Set in Vercel env vars
stripe.api_key = os.getenv("STRIPE_SECRET_KEY")
endpoint_secret = os.getenv("STRIPE_WEBHOOK_SECRET")

# In production: use Upstash Redis or Postgres
# For now: temp storage - replace this
PAID_KEYS_DB = {}

def generate_api_key():
    return f"hyat_sk_{secrets.token_urlsafe(32)}"

@app.post("/api/stripe-webhook")
async def stripe_webhook(request: Request, stripe_signature: str = Header(None)):
    payload = await request.body()
    
    try:
        event = stripe.Webhook.construct_event(
            payload, stripe_signature, endpoint_secret
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    
    # Handle successful payment
    if event['type'] == 'checkout.session.completed':
        session = event['data']['object']
        customer_email = session.get('customer_details', {}).get('email')
        
        if customer_email:
            # Generate API key
            api_key = generate_api_key()
            PAID_KEYS_DB[api_key] = {
                'email': customer_email,
                'plan': 'pro',
                'active': True
            }
            
            # TODO: Send email with API key using SendGrid/Resend
            print(f"New Pro user: {customer_email} | Key: {api_key}")
            
            # TODO: Add key to your env var API_KEYS or DB
            # For now it logs. In production, update Upstash Redis:
            # redis.sadd("paid_keys", api_key)
    
    # Handle subscription cancellation
    elif event['type'] == 'customer.subscription.deleted':
        # TODO: Deactivate their API key
        pass
    
    return JSONResponse({"status": "success"})

@app.get("/api/stripe-webhook")
async def webhook_health():
    return {"status": "Webhook endpoint ready"}
