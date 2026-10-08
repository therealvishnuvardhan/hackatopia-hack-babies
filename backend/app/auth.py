"""GitHub OAuth (web application flow) and server-side sessions.

The access token never leaves the backend (NFR-4): the browser only holds an opaque, HttpOnly
session cookie. Sessions and per-run tokens live in memory and are never written to graph state.
"""
import secrets
import time
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

from app import config

router = APIRouter(prefix="/auth", tags=["auth"])

AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
TOKEN_URL = "https://github.com/login/oauth/access_token"
API = "https://api.github.com"
SCOPE = "public_repo"          # enough to branch, commit and open PRs on public repositories
SESSION_COOKIE = "sbom_session"
STATE_COOKIE = "sbom_oauth_state"
SESSION_TTL = 8 * 3600

SESSIONS: dict[str, dict] = {}     # session id -> {"token", "user", "expires"}
RUN_TOKENS: dict[str, str] = {}    # run id -> token of the user who started / approved the run


def oauth_configured() -> bool:
    return bool(config.GITHUB_CLIENT_ID and config.GITHUB_CLIENT_SECRET)


def session_of(request: Request) -> dict | None:
    sid = request.cookies.get(SESSION_COOKIE)
    session = SESSIONS.get(sid) if sid else None
    if session and session["expires"] < time.time():
        SESSIONS.pop(sid, None)
        return None
    return session


def remember_run_token(run_id: str, request: Request) -> None:
    session = session_of(request)
    if session:
        RUN_TOKENS[run_id] = session["token"]


def token_for_run(run_id: str | None) -> str:
    """Token used to open the PR: the signed-in user's, else the server-wide GITHUB_TOKEN."""
    return RUN_TOKENS.get(run_id or "", "") or config.GITHUB_TOKEN


def _safe_next(path: str | None) -> str:
    """Only same-site relative paths are accepted as a post-login destination (no open redirect)."""
    if path and path.startswith("/") and not path.startswith("//") and "\\" not in path:
        return path
    return "/"


def _cookie(response, name: str, value: str, max_age: int) -> None:
    response.set_cookie(name, value, max_age=max_age, httponly=True, samesite="lax",
                        secure=config.BACKEND_URL.startswith("https://"), path="/")


@router.get("/github/login")
def login(next: str | None = None):
    if not oauth_configured():
        raise HTTPException(503, "GitHub OAuth is not configured (GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET)")
    state = secrets.token_urlsafe(24)
    params = {
        "client_id": config.GITHUB_CLIENT_ID,
        "redirect_uri": f"{config.BACKEND_URL}/auth/github/callback",
        "scope": SCOPE,
        "state": state,
    }
    response = RedirectResponse(f"{AUTHORIZE_URL}?{urlencode(params)}", status_code=302)
    _cookie(response, STATE_COOKIE, f"{state}|{_safe_next(next)}", max_age=600)   # CSRF protection
    return response


@router.get("/github/callback")
async def callback(request: Request, code: str | None = None, state: str | None = None,
                   error: str | None = None):
    expected, _, next_path = request.cookies.get(STATE_COOKIE, "").partition("|")
    target = config.FRONTEND_URL + _safe_next(next_path)

    def back(reason: str | None = None) -> RedirectResponse:
        sep = "&" if "?" in target else "?"
        response = RedirectResponse(target + (f"{sep}auth_error={reason}" if reason else ""), status_code=302)
        response.delete_cookie(STATE_COOKIE, path="/")
        return response

    if error or not code:
        return back("denied")
    if not expected or not state or not secrets.compare_digest(expected, state):
        return back("state_mismatch")

    try:
        async with httpx.AsyncClient(timeout=config.HTTP_TIMEOUT) as client:
            r = await client.post(TOKEN_URL, headers={"Accept": "application/json"}, data={
                "client_id": config.GITHUB_CLIENT_ID,
                "client_secret": config.GITHUB_CLIENT_SECRET,
                "code": code,
                "redirect_uri": f"{config.BACKEND_URL}/auth/github/callback",
            })
            token = r.json().get("access_token")
            if not token:
                return back("exchange_failed")
            u = await client.get(f"{API}/user", headers={"Authorization": f"Bearer {token}",
                                                         "Accept": "application/vnd.github+json"})
            u.raise_for_status()
            profile = u.json()
    except (httpx.HTTPError, ValueError):
        return back("github_unreachable")

    sid = secrets.token_urlsafe(32)
    SESSIONS[sid] = {
        "token": token,
        "expires": time.time() + SESSION_TTL,
        "user": {"login": profile["login"], "name": profile.get("name"),
                 "avatar_url": profile.get("avatar_url"), "html_url": profile.get("html_url")},
    }
    response = back()
    _cookie(response, SESSION_COOKIE, sid, max_age=SESSION_TTL)
    return response


@router.get("/me")
def me(request: Request):
    session = session_of(request)
    return {
        "oauth_configured": oauth_configured(),
        "authenticated": bool(session),
        "user": session["user"] if session else None,
        # True when a PR can be opened without signing in (server-wide token or stub mode).
        "server_token": bool(config.GITHUB_TOKEN) or config.STUBS["open_pr"],
    }


@router.post("/logout")
def logout(request: Request):
    from fastapi.responses import JSONResponse

    SESSIONS.pop(request.cookies.get(SESSION_COOKIE, ""), None)
    response = JSONResponse({"ok": True})
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


@router.get("/repos")
async def repos(request: Request):
    """The signed-in user's public repositories, most recently pushed first (for the repo picker)."""
    session = session_of(request)
    if not session:
        raise HTTPException(401, "not signed in")
    try:
        async with httpx.AsyncClient(timeout=config.HTTP_TIMEOUT) as client:
            r = await client.get(f"{API}/user/repos", params={
                "visibility": "public", "sort": "pushed", "per_page": 50,
                "affiliation": "owner,collaborator,organization_member",
            }, headers={"Authorization": f"Bearer {session['token']}", "Accept": "application/vnd.github+json"})
            r.raise_for_status()
    except httpx.HTTPError as e:
        raise HTTPException(502, "could not list repositories from GitHub") from e
    return [{"full_name": x["full_name"], "html_url": x["html_url"], "language": x.get("language"),
             "can_push": bool((x.get("permissions") or {}).get("push"))} for x in r.json()]
