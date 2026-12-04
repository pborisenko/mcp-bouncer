"""Exercise the actual Go binary and FastMCP app locally, with no external service."""
import base64
import hashlib
import json
import logging
import os
import pty
import re
import select
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
from starlette.testclient import TestClient

ISSUER = "https://auth.example.org"
RESOURCE = "https://mcp.example.org/mcp"
REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
PASSWORD = b"example test password"


def password_hash(binary):
    # Drive the same non-echoing terminal prompt an installer uses.
    master, slave = pty.openpty()
    process = subprocess.Popen(
        [binary, "hash-password"], stdin=slave, stderr=slave, stdout=subprocess.PIPE,
    )
    os.close(slave)
    try:
        for _ in range(2):
            prompt = b""
            deadline = time.monotonic() + 10
            while not prompt.endswith(b": "):
                if not select.select([master], [], [], max(0, deadline - time.monotonic()))[0]:
                    raise RuntimeError("hash-password prompt timed out")
                prompt += os.read(master, 4096)
            # ReadPassword disables echo immediately after writing the prompt.
            time.sleep(0.05)
            os.write(master, PASSWORD + b"\n")
        result, _ = process.communicate(timeout=10)
        if process.returncode:
            raise RuntimeError("hash-password failed")
        return result.decode().strip()
    finally:
        os.close(master)
        if process.poll() is None:
            process.kill()
            process.wait()


def exercise(local_url):
    from fastmcp_server import app

    logging.getLogger("httpx").setLevel(logging.WARNING)

    with httpx.Client(base_url=local_url, trust_env=False, timeout=5) as oauth:
        for _ in range(100):
            try:
                if oauth.get("/health").status_code == 200:
                    break
            except httpx.ConnectError:
                time.sleep(0.05)
        else:
            raise RuntimeError("OAuth server did not start")

        with TestClient(app, base_url="https://mcp.example.org") as mcp:
            challenge = mcp.post("/mcp")
            assert challenge.status_code == 401
            metadata_url = re.search(r'resource_metadata="([^"]+)"', challenge.headers["WWW-Authenticate"])[1]
            metadata = mcp.get(metadata_url).raise_for_status().json()
            assert metadata["resource"] == RESOURCE and metadata["authorization_servers"] == [ISSUER]

            server_metadata = oauth.get("/.well-known/oauth-authorization-server").raise_for_status().json()
            assert server_metadata["issuer"] == ISSUER and "S256" in server_metadata["code_challenge_methods_supported"]
            registration = oauth.post("/register", json={
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
            }).raise_for_status().json()

            verifier = "1234567890" * 6
            challenge_s256 = base64.urlsafe_b64encode(
                hashlib.sha256(verifier.encode()).digest()
            ).decode().rstrip("=")
            login_page = oauth.get("/authorize", params={
                "client_id": registration["client_id"], "redirect_uri": REDIRECT, "resource": RESOURCE,
                "response_type": "code", "code_challenge": challenge_s256, "code_challenge_method": "S256",
                "state": "integration-test", "scope": "mcp",
            }).raise_for_status()
            fields = dict(re.findall(r'name="(flow|csrf)" value="([^"]+)"', login_page.text))
            response = oauth.post("/authorize", data={
                **fields, "decision": "allow", "username": "owner", "password": PASSWORD.decode(),
            }, headers={
                # The local test bypasses TLS. A browser sends this cookie over HTTPS.
                "Cookie": login_page.headers["Set-Cookie"].split(";", 1)[0], "Origin": ISSUER,
            })
            assert response.status_code == 303
            callback = parse_qs(urlsplit(response.headers["Location"]).query)
            assert callback["iss"] == [ISSUER] and callback["state"] == ["integration-test"]
            tokens = oauth.post("/token", data={
                "client_id": registration["client_id"], "redirect_uri": REDIRECT, "resource": RESOURCE,
                "grant_type": "authorization_code", "code": callback["code"][0], "code_verifier": verifier,
            }).raise_for_status().json()

            headers = {"Authorization": f'Bearer {tokens["access_token"]}',
                       "Accept": "application/json, text/event-stream"}
            initialized = mcp.post("/mcp", headers=headers, json={
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                           "clientInfo": {"name": "local-smoke-test", "version": "1"}},
            }).raise_for_status().json()
            protocol = initialized["result"]["protocolVersion"]
            headers["MCP-Protocol-Version"] = protocol
            result = mcp.post("/mcp", headers=headers, json={
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "ping", "arguments": {}},
            }).raise_for_status().json()
            assert result["result"]["content"][0]["text"] == "pong"

            oauth.post("/revoke", data={
                "client_id": registration["client_id"], "token": tokens["refresh_token"],
            }).raise_for_status()
            rejected = mcp.post("/mcp", headers=headers)
            assert rejected.status_code == 401 and 'error="invalid_token"' in rejected.headers["WWW-Authenticate"]


def main():
    binary = str(Path(sys.argv[1]).resolve())
    key = subprocess.check_output([binary, "introspection-key"], text=True).strip()
    hashed = password_hash(binary)
    with tempfile.TemporaryDirectory() as directory:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        local_url = f"http://127.0.0.1:{port}"
        os.environ.update({
            "OAUTH_ISSUER": ISSUER, "OAUTH_USER": "owner", "MCP_RESOURCE": RESOURCE,
            "MCP_INTROSPECTION_KEY": key, "MCP_INTROSPECTION_URL": local_url + "/introspect",
        })
        env = {**os.environ, "OAUTH_LISTEN": f"127.0.0.1:{port}", "OAUTH_PASSWORD_HASH": hashed,
               "OAUTH_RESOURCES": json.dumps({RESOURCE: key}), "OAUTH_REDIRECT_URIS": json.dumps([REDIRECT]),
               "OAUTH_DB": str(Path(directory) / "oauth.sqlite")}
        with subprocess.Popen([binary], env=env) as server:
            try:
                exercise(local_url)
            finally:
                server.terminate()
                server.wait(timeout=15)
    print("OK: discovery, login with PKCE, FastMCP tool call, revocation and HTTP 401")


if __name__ == "__main__":
    main()
