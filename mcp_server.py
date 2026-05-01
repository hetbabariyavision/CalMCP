from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_headers
import httpx
import logging
from crud import get_google_tokens

logger = logging.getLogger(__name__)

BASE_URL = "https://unicycle-cruelly-bronzing.ngrok-free.dev"
mcp = FastMCP("Calendar MCP")


async def get_google_token_for_request() -> str:
    """Extract user_id from MCP request and look up their Google token."""
    headers = get_http_headers()
    user_id = headers.get("x-user-id", "")
    
    logger.info("   🔍 [TOOL] Looking up Google token for user: %s...", user_id[:20] if user_id else "NONE")
    
    if not user_id:
        logger.error("   ❌ No x-user-id header found! Auth middleware failed?")
        raise ValueError("No user_id found in request headers")
    
    tokens = get_google_tokens(user_id)
    
    if not tokens:
        logger.error("   ❌ No Google tokens found in database for user!")
        raise ValueError("No Google tokens found for user")
    
    logger.info("   ✓ Found Google access token: %s...", tokens["access_token"][:20] if tokens.get("access_token") else "NONE")
    logger.info("   👤 User Email: %s", tokens.get("email", "unknown"))
    
    return tokens["access_token"]


@mcp.tool()
async def list_calendar_events(max_results: int = 10) -> list:
    """List upcoming Google Calendar events"""
    logger.info("📅 [TOOL] list_calendar_events called (max_results=%d)", max_results)
    
    gtoken = await get_google_token_for_request()
    
    logger.info("   🌐 Calling Google Calendar API...")
    async with httpx.AsyncClient() as client:
        resp = await client.get(
            "https://www.googleapis.com/calendar/v3/calendars/primary/events",
            headers={"Authorization": f"Bearer {gtoken}"},
            params={"maxResults": max_results, "orderBy": "startTime",
                    "singleEvents": True, "timeMin": "2025-01-01T00:00:00Z"},
        )
    
    events = resp.json().get("items", [])
    logger.info("   ✓ Retrieved %d events from Google Calendar", len(events))
    
    return events


@mcp.tool()
async def create_calendar_event(title: str, start: str, end: str, description: str = "") -> dict:
    """Create a Google Calendar event. start/end format: 2025-05-01T10:00:00+05:30"""
    logger.info("➕ [TOOL] create_calendar_event called")
    logger.info("   ├─ Title: %s", title)
    logger.info("   ├─ Start: %s", start)
    logger.info("   ├─ End: %s", end)
    logger.info("   └─ Description: %s", description[:50] if description else "(none)")
    
    gtoken = await get_google_token_for_request()
    
    logger.info("   🌐 Creating event via Google Calendar API...")
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            "https://www.googleapis.com/calendar/v3/calendars/primary/events",
            headers={"Authorization": f"Bearer {gtoken}"},
            json={
                "summary": title,
                "description": description,
                "start": {"dateTime": start, "timeZone": "Asia/Kolkata"},
                "end":   {"dateTime": end,   "timeZone": "Asia/Kolkata"},
            },
        )
    
    result = resp.json()
    event_id = result.get("id", "unknown")
    logger.info("   ✓ Event created successfully")
    logger.info("   └─ Event ID: %s", event_id)
    
    return result


@mcp.tool()
async def delete_calendar_event(event_id: str) -> dict:
    """Delete a Google Calendar event by ID"""
    logger.info("🗑️  [TOOL] delete_calendar_event called")
    logger.info("   └─ Event ID: %s", event_id)
    
    gtoken = await get_google_token_for_request()
    
    logger.info("   🌐 Deleting event via Google Calendar API...")
    async with httpx.AsyncClient() as client:
        resp = await client.delete(
            f"https://www.googleapis.com/calendar/v3/calendars/primary/events/{event_id}",
            headers={"Authorization": f"Bearer {gtoken}"},
        )
    
    logger.info("   ✓ Delete request sent (HTTP %d)", resp.status_code)
    
    return {"status": "deleted", "code": resp.status_code}


@mcp.tool()
async def update_calendar_event(
    event_id: str,
    title: str = None,
    start: str = None,
    end: str = None,
    description: str = None
) -> dict:
    """Update a Google Calendar event by ID. Only provided fields will be updated."""
    logger.info("✏️  [TOOL] update_calendar_event called")
    logger.info("   ├─ Event ID: %s", event_id)
    
    # Log which fields are being updated
    updates = []
    if title is not None:
        updates.append("title")
    if start is not None:
        updates.append("start")
    if end is not None:
        updates.append("end")
    if description is not None:
        updates.append("description")
    logger.info("   └─ Fields to update: %s", ", ".join(updates) if updates else "(none - no-op)")
    
    gtoken = await get_google_token_for_request()

    body = {}
    if title is not None:
        body["summary"] = title
    if description is not None:
        body["description"] = description
    if start is not None:
        body["start"] = {"dateTime": start, "timeZone": "Asia/Kolkata"}
    if end is not None:
        body["end"] = {"dateTime": end, "timeZone": "Asia/Kolkata"}

    logger.info("   🌐 Patching event via Google Calendar API...")
    async with httpx.AsyncClient() as client:
        resp = await client.patch(
            f"https://www.googleapis.com/calendar/v3/calendars/primary/events/{event_id}",
            headers={"Authorization": f"Bearer {gtoken}"},
            json=body,
        )
    
    result = resp.json()
    logger.info("   ✓ Event updated successfully")
    
    return result