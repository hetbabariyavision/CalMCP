
from fastapi import FastAPI, Form, Request, HTTPException
from fastapi.responses import RedirectResponse, JSONResponse, HTMLResponse
from starlette.middleware.base import BaseHTTPMiddleware
from contextlib import asynccontextmanager
from jose import jwt, JWTError
import secrets, time, hashlib, base64, logging, httpx, os
from urllib.parse import urlencode
from dotenv import load_dotenv

load_dotenv()

from crud import save_oauth_code, get_oauth_code, save_user_token, save_google_tokens, get_google_tokens
from init_db import init_db
from mcp_server import mcp, BASE_URL

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s | %(levelname)-8s | %(name)s | %(message)s',
    datefmt='%H:%M:%S'
)
logger = logging.getLogger(__name__)

pending_auth: dict[str, dict] = {}

GOOGLE_CLIENT_ID     = os.environ["GOOGLE_CLIENT_ID"]
GOOGLE_CLIENT_SECRET = os.environ["GOOGLE_CLIENT_SECRET"]
JWT_SECRET           = os.environ["JWT_SECRET"]
AUDIENCE             = "calendar-mcp"

GOOGLE_REDIRECT_URI  = f"{BASE_URL}/google/callback"

# Google Calendar scopes
GOOGLE_SCOPES = " ".join([
    "openid",
    "email",
    "profile",
    "https://www.googleapis.com/auth/calendar",
])



# ─────────────────────────────────────────
# Lifespan
# ─────────────────────────────────────────
mcp_app = mcp.http_app(path="/")

@asynccontextmanager
async def lifespan(app):
    async with mcp_app.router.lifespan_context(app):
        yield

app = FastAPI(lifespan=lifespan)
init_db()


# ─────────────────────────────────────────
# Auth Middleware
# ─────────────────────────────────────────
class MCPAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.url.path.startswith("/mcp"):
            logger.info("🔒 [MIDDLEWARE] Step 7: MCP request received - validating JWT")
            auth_header = request.headers.get("Authorization", "")
            
            if not auth_header.startswith("Bearer "):
                logger.warning("   ❌ No Bearer token in Authorization header")
                return JSONResponse(
                    status_code=401,
                    content={"error": "unauthorized"},
                    headers={"WWW-Authenticate": f'Bearer resource_metadata="{BASE_URL}/.well-known/oauth-protected-resource"'},
                )
            
            token = auth_header[len("Bearer "):]
            logger.info("   ├─ Token received: %s...", token[:30])
            
            try:
                payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"], audience=AUDIENCE)
                user_id = payload["sub"]
                request.state.user_id = user_id
                
                logger.info("   ✓ JWT validated successfully")
                logger.info("   ├─ User ID: %s...", user_id[:20])
                logger.info("   ├─ Issuer: %s", payload.get("iss", "unknown"))
                logger.info("   ├─ Audience: %s", payload.get("aud", "unknown"))
                logger.info("   ├─ Issued At: %s", payload.get("iat", "unknown"))
                logger.info("   └─ Expires: %s", payload.get("exp", "unknown"))
                
                # Inject user_id into a custom header for MCP server to read (headers must be bytes)
                request.headers.__dict__["_list"].append((b"x-user-id", user_id.encode()))
                logger.info("   💉 Injected x-user-id header for MCP tool")
                
            except JWTError as e:
                logger.error("   ❌ JWT validation failed: %s", e)
                return JSONResponse(
                    status_code=401,
                    content={"error": "invalid_token"},
                    headers={"WWW-Authenticate": f'Bearer resource_metadata="{BASE_URL}/.well-known/oauth-protected-resource"'},
                )
        return await call_next(request)

app.add_middleware(MCPAuthMiddleware)


# ─────────────────────────────────────────
# DISCOVERY
# ─────────────────────────────────────────
@app.get("/.well-known/oauth-authorization-server")
async def well_known():
    """Step 1: OAuth Discovery - Claude learns where to find auth endpoints"""
    logger.info("🔍 [DISCOVERY] Claude requested OAuth server metadata")
    logger.info("   ↳ Returning: authorize=%s/token=%s", 
                f"{BASE_URL}/oauth/authorize", 
                f"{BASE_URL}/oauth/token")
    return {
        "issuer": BASE_URL,
        "authorization_endpoint": f"{BASE_URL}/oauth/authorize",
        "token_endpoint": f"{BASE_URL}/oauth/token",
        "registration_endpoint": f"{BASE_URL}/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["read", "write"],
    }

@app.get("/.well-known/oauth-protected-resource")
@app.get("/.well-known/oauth-protected-resource/mcp")
async def protected_resource():
    return {
        "resource": BASE_URL,
        "authorization_servers": [BASE_URL],
        "scopes_supported": ["read", "write"],
        "bearer_methods_supported": ["header"],
    }


# ─────────────────────────────────────────
# REGISTER
# ─────────────────────────────────────────
@app.post("/register")
async def register(request: Request):
    """Step 2: Client Registration - Claude registers as OAuth client"""
    body = await request.json()
    redirect_uris = body.get("redirect_uris", [])
    logger.info("📝 [REGISTER] Claude registering as OAuth client")
    logger.info("   ↳ Redirect URIs: %s", redirect_uris)
    return {
        "client_id": "claude-client",
        "client_id_issued_at": int(time.time()),
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "redirect_uris": redirect_uris,
    }


# ─────────────────────────────────────────
# AUTHORIZE → redirect to Google
# ─────────────────────────────────────────
@app.get("/oauth/authorize")
async def authorize(
    client_id: str, redirect_uri: str, state: str,
    code_challenge: str, code_challenge_method: str = "S256",
    response_type: str = "code",
):
    """Step 3: Authorization Request - Save params, redirect to Google"""
    google_state = secrets.token_urlsafe(32)
    
    # Store MCP params keyed by google_state for later retrieval
    pending_auth[google_state] = {
        "redirect_uri": redirect_uri,
        "state": state,
        "code_challenge": code_challenge,
    }
    
    logger.info("🔐 [AUTHORIZE] Step 3: Received MCP authorization request")
    logger.info("   ├─ Client ID: %s", client_id)
    logger.info("   ├─ Claude State: %s", state)
    logger.info("   ├─ Redirect URI: %s", redirect_uri)
    logger.info("   ├─ Code Challenge: %s...", code_challenge[:20])
    logger.info("   ├─ Method: %s", code_challenge_method)
    logger.info("   └─ Generated google_state: %s...", google_state[:20])
    logger.info("   💾 Stored in pending_auth[%s...] = {...}", google_state[:20])
    
    # Build Google OAuth URL
    params = {
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": GOOGLE_SCOPES,
        "state": google_state,
        "access_type": "offline",
        "prompt": "consent",
    }
    google_url = f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}"
    
    logger.info("   ↪ Redirecting to Google OAuth...")
    logger.info("      URL: https://accounts.google.com/o/oauth2/v2/auth?...")
    return RedirectResponse(google_url)


# ─────────────────────────────────────────
# GOOGLE CALLBACK — exchange code, get tokens
# ─────────────────────────────────────────
@app.get("/google/callback")
async def google_callback(code: str, state: str):
    """Step 5: Google Callback - Exchange code, save tokens, return to Claude"""
    logger.info("🔙 [CALLBACK] Step 5: Google redirected back with auth code")
    logger.info("   ├─ Google State: %s...", state[:20] if state else "NONE")
    logger.info("   └─ Auth Code: %s...", code[:20] if code else "NONE")
    
    # Retrieve saved MCP OAuth params using google_state
    mcp_params = pending_auth.pop(state, None)
    if not mcp_params:
        logger.error("   ❌ Invalid or expired state! Not found in pending_auth")
        raise HTTPException(400, "Invalid or expired state")
    
    logger.info("   ✓ Found pending_auth entry for state %s...", state[:20])
    logger.info("   ├─ Original Claude state: %s", mcp_params["state"])
    logger.info("   └─ Original redirect_uri: %s", mcp_params["redirect_uri"])
    
    # Exchange Google auth code for tokens
    logger.info("   🔄 Exchanging Google auth code for tokens...")
    async with httpx.AsyncClient() as client:
        token_resp = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "redirect_uri": GOOGLE_REDIRECT_URI,
                "grant_type": "authorization_code",
            },
        )
    
    if token_resp.status_code != 200:
        logger.error("   ❌ Google token exchange failed: %s", token_resp.text)
        raise HTTPException(400, "Failed to get Google tokens")
    
    google_tokens = token_resp.json()
    google_access_token = google_tokens["access_token"]
    google_refresh_token = google_tokens.get("refresh_token", "")
    expires_in = google_tokens.get("expires_in", 3600)
    
    logger.info("   ✓ Google tokens received")
    logger.info("   ├─ Access Token: %s...", google_access_token[:20])
    logger.info("   ├─ Refresh Token: %s", "YES" if google_refresh_token else "NO (WARNING!)")
    logger.info("   └─ Expires in: %s seconds (~%s hours)", expires_in, expires_in//3600)
    
    # Get user info from Google
    logger.info("   👤 Fetching user info from Google...")
    async with httpx.AsyncClient() as client:
        userinfo_resp = await client.get(
            "https://www.googleapis.com/oauth2/v3/userinfo",
            headers={"Authorization": f"Bearer {google_access_token}"},
        )
    userinfo = userinfo_resp.json()
    user_id = userinfo["sub"]
    email = userinfo["email"]
    
    logger.info("   ✓ User authenticated: %s (ID: %s...)", email, user_id[:20])
    
    # Store Google tokens for later Calendar API calls
    logger.info("   💾 Saving Google tokens to database...")
    save_google_tokens(user_id, google_access_token, google_refresh_token, email)
    logger.info("   ✓ Tokens saved to google_tokens table")
    
    # Generate MCP authorization code
    code_val = secrets.token_urlsafe(32)
    logger.info("   🎫 Generated MCP auth code: %s...", code_val[:20])
    
    # Save code with PKCE challenge for verification later
    save_oauth_code(
        code=code_val,
        user_id=user_id,
        code_challenge=mcp_params["code_challenge"],
    )
    logger.info("   💾 Saved to oauth_codes table (user_id=%s..., challenge=%s...)", 
                user_id[:20], mcp_params["code_challenge"][:20])
    
    # Redirect back to Claude with auth code
    redirect_url = f"{mcp_params['redirect_uri']}?code={code_val}&state={mcp_params['state']}"
    logger.info("   ↪ Redirecting back to Claude:")
    logger.info("      %s?code=%s...&state=%s", 
                mcp_params['redirect_uri'], code_val[:20], mcp_params['state'])
    
    return RedirectResponse(redirect_url, status_code=302)


# ─────────────────────────────────────────
# TOKEN
# ─────────────────────────────────────────
def verify_pkce(verifier: str, challenge: str) -> bool:
    digest = hashlib.sha256(verifier.encode()).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return computed == challenge

@app.post("/oauth/token")
async def token(
    grant_type: str = Form(...), code: str = Form(...),
    code_verifier: str = Form(...), client_id: str = Form(default=""),
    redirect_uri: str = Form(default=""),
):
    """Step 6: Token Exchange - Verify PKCE, issue JWT for /mcp access"""
    logger.info("🎟️  [TOKEN] Step 6: Token exchange request")
    logger.info("   ├─ Grant Type: %s", grant_type)
    logger.info("   ├─ Auth Code: %s...", code[:20] if code else "NONE")
    logger.info("   ├─ Code Verifier: %s...", code_verifier[:20] if code_verifier else "NONE")
    logger.info("   └─ Client ID: %s", client_id or "(empty)")
    
    if grant_type != "authorization_code":
        logger.error("   ❌ Unsupported grant type: %s", grant_type)
        raise HTTPException(400, "unsupported_grant_type")
    
    # Look up the authorization code
    row = get_oauth_code(code)
    if not row:
        logger.error("   ❌ Auth code not found in database")
        raise HTTPException(400, "invalid_grant")
    
    logger.info("   ✓ Found auth code in database")
    logger.info("   ├─ User ID: %s...", row["user_id"][:20] if row["user_id"] else "NONE")
    logger.info("   └─ Stored Challenge: %s...", row["code_challenge"][:20] if row["code_challenge"] else "NONE")
    
    # Verify PKCE
    logger.info("   🔐 Verifying PKCE challenge...")
    if not verify_pkce(code_verifier, row["code_challenge"]):
        logger.error("   ❌ PKCE verification failed!")
        raise HTTPException(400, "invalid_grant")
    logger.info("   ✓ PKCE verification passed")
    
    # Generate JWT access token
    now = int(time.time())
    access_token = jwt.encode(
        {"sub": row["user_id"], "iss": BASE_URL, "aud": AUDIENCE, "iat": now, "exp": now + 86400},
        JWT_SECRET, algorithm="HS256",
    )
    refresh_token = secrets.token_urlsafe(32)
    
    logger.info("   🎫 Generated JWT access token")
    logger.info("   ├─ User ID: %s...", row["user_id"][:20])
    logger.info("   ├─ Issuer: %s", BASE_URL)
    logger.info("   ├─ Audience: %s", AUDIENCE)
    logger.info("   ├─ Issued At: %s", now)
    logger.info("   ├─ Expires: %s (24 hours)", now + 86400)
    logger.info("   └─ Refresh Token: %s...", refresh_token[:20])
    
    # Save tokens
    save_user_token(row["user_id"], access_token, refresh_token)
    logger.info("   💾 Saved to user_tokens table")
    logger.info("   ✓ Token exchange complete - Claude now has JWT for /mcp")
    
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": 86400,
        "refresh_token": refresh_token,
        "scope": "read write",
    }


app.mount("/mcp", mcp_app)

logger.info("═" * 60)
logger.info("🚀 Calendar MCP Server Starting")
logger.info("   Base URL: %s", BASE_URL)
logger.info("   MCP Endpoint: %s/mcp", BASE_URL)
logger.info("   OAuth Discovery: %s/.well-known/oauth-authorization-server", BASE_URL)
logger.info("═" * 60)