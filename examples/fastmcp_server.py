"""Protected Streamable HTTP endpoint using FastMCP from the official MCP SDK."""
import os
import time
from urllib.parse import quote_plus, urlsplit

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse

ISSUER = os.environ["OAUTH_ISSUER"]
RESOURCE = os.environ["MCP_RESOURCE"]
SUBJECT = os.environ["OAUTH_USER"]
KEY = os.environ["MCP_INTROSPECTION_KEY"]
INTROSPECT = os.environ.get(
    "MCP_INTROSPECTION_URL", "http://127.0.0.1:9000/introspect"
)

parts = urlsplit(RESOURCE)
origin = f"{parts.scheme}://{parts.netloc}"
mcp_path = parts.path or "/"
metadata_path = "/.well-known/oauth-protected-resource" + parts.path.rstrip("/")
challenge = f'Bearer resource_metadata="{origin}{metadata_path}", scope="mcp"'

mcp = FastMCP(
    "Example MCP",
    streamable_http_path=mcp_path,
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[parts.netloc],
        allowed_origins=[origin],
    ),
)


@mcp.tool()
def ping() -> str:
    """Check that the protected MCP server is reachable."""
    return "pong"


class ProtectedMCP:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope["path"]
        if path == metadata_path and scope["method"] in {"GET", "HEAD"}:
            response = JSONResponse({
                "resource": RESOURCE,
                "authorization_servers": [ISSUER],
                "scopes_supported": ["mcp"],
                "bearer_methods_supported": ["header"],
            })
        elif path == mcp_path:
            response = await self.authenticate(scope)
            if response is None:
                await self.app(scope, receive, send)
                return
        else:
            response = JSONResponse({"error": "not_found"}, status_code=404)
        await response(scope, receive, send)

    @staticmethod
    async def authenticate(scope):
        values = [value for key, value in scope["headers"] if key == b"authorization"]
        fields = values[0].split() if len(values) == 1 else []
        if len(fields) != 2 or fields[0].lower() != b"bearer":
            return JSONResponse({"error": "unauthorized"}, 401, {
                "WWW-Authenticate": challenge,
            })

        try:
            token = fields[1].decode("ascii")
        except UnicodeDecodeError:
            token = ""
        if not token or len(token) > 1024:
            return JSONResponse({"error": "invalid_token"}, 401, {
                "WWW-Authenticate": challenge + ', error="invalid_token"',
            })

        try:
            async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
                result = await client.post(
                    INTROSPECT,
                    auth=(quote_plus(RESOURCE), KEY),
                    data={"token": token, "token_type_hint": "access_token"},
                )
                result.raise_for_status()
                claims = result.json()
                if not isinstance(claims, dict):
                    raise ValueError("invalid introspection response")
        except (httpx.HTTPError, ValueError):
            return JSONResponse({"error": "temporarily_unavailable"}, 503)

        expires = claims.get("exp")
        if (
            claims.get("active") is not True
            or claims.get("aud") != RESOURCE
            or claims.get("iss") != ISSUER
            or claims.get("sub") != SUBJECT
            or type(expires) is not int
            or expires <= time.time()
        ):
            return JSONResponse({"error": "invalid_token"}, 401, {
                "WWW-Authenticate": challenge + ', error="invalid_token"',
            })
        scopes = claims.get("scope")
        if not isinstance(scopes, str) or "mcp" not in scopes.split():
            return JSONResponse({"error": "insufficient_scope"}, 403, {
                "WWW-Authenticate": challenge + ', error="insufficient_scope"',
            })
        return None


app = ProtectedMCP(mcp.streamable_http_app())
