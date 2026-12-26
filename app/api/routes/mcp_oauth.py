from __future__ import annotations

from collections.abc import Generator
from html import escape
from urllib.parse import urlencode

from fastapi import (
    APIRouter,
    Depends,
    Form,
    HTTPException,
    Request,
)
from sqlalchemy import select
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.exceptions import AuthenticationError
from app.database.models import User
from app.security.authentication import verify_bearer_token
from app.services.mcp_oauth_service import MCPOAuthService, OAuthError
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import httpx

from fastapi import Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from app.database.models import (
    User,
    GitHubAccount,
    OAuthCredential,
)
from app.security.encryption import SecretEncryptor


router = APIRouter(tags=["MCP OAuth"])


# --------------------------------------------------
# Dependencies
# --------------------------------------------------


def get_oauth_service(request: Request) -> MCPOAuthService:
    container = request.app.state.container

    return MCPOAuthService(resource_url=container.settings.mcp_resource_url)


def get_db(request: Request) -> Generator[Session, None, None]:
    container = request.app.state.container

    with container.db.session() as session:
        yield session


def get_authenticated_user(request: Request) -> str:
    user_id = request.session.get("devopspilot_user_id")

    if not user_id:
        raise HTTPException(
            status_code=401,
            detail="Please authenticate with GitHub first.",
        )

    container = request.app.state.container

    with container.db.session() as db:
        user = db.get(User, user_id)

        if user is None or not user.is_active:
            request.session.clear()
            raise HTTPException(401, "User not found or inactive")

    return user_id

@router.get("/oauth/github/start")
def github_login_start(request: Request):
    container = request.app.state.container
    settings = container.settings

    state = secrets.token_urlsafe(32)

    # Preserve the original MCP authorization request.
    pending = request.session.get("pending_oauth")

    if not pending:
        raise HTTPException(400, "MCP authorization request is missing")

    request.session["github_login_state"] = state

    params = {
        "client_id": settings.github_client_id,
        "redirect_uri": settings.github_mcp_redirect_uri,
        "scope": "repo read:org",
        "state": state,
    }

    return RedirectResponse(
        "https://github.com/login/oauth/authorize?"
        + urlencode(params),
        status_code=302,
    )


@router.get("/oauth/github/callback")
async def github_login_callback(
    request: Request,
    code: str,
    state: str,
):
    container = request.app.state.container
    settings = container.settings

    expected_state = request.session.pop("github_login_state", None)

    if not expected_state or not secrets.compare_digest(
        expected_state, state
    ):
        raise HTTPException(400, "Invalid or expired OAuth state")

    # Exchange GitHub authorization code.
    async with httpx.AsyncClient(timeout=20.0) as client:
        token_response = await client.post(
            "https://github.com/login/oauth/access_token",
            data={
                "client_id": settings.github_client_id,
                "client_secret": settings.github_client_secret,
                "code": code,
                "redirect_uri": settings.github_mcp_redirect_uri,
            },
            headers={"Accept": "application/json"},
        )

        token_response.raise_for_status()
        token_data = token_response.json()

        access_token = token_data.get("access_token")

        if not access_token:
            raise HTTPException(400, "GitHub authentication failed")

        # Retrieve GitHub identity.
        profile_response = await client.get(
            "https://api.github.com/user",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/vnd.github+json",
            },
        )

        profile_response.raise_for_status()
        profile = profile_response.json()

    github_user_id = str(profile["id"])
    github_login = profile["login"]

    encryptor = SecretEncryptor(settings.encryption_key)

    # Find or create the DevOpsPilot user.
    with container.db.session() as db:
        account = db.scalar(
            select(GitHubAccount).where(
                GitHubAccount.github_user_id == github_user_id
            )
        )

        if account:
            user = db.get(User, account.user_id)

            if user is None or not user.is_active:
                raise HTTPException(403, "Account is inactive")

        else:
            user = User(
                id=str(uuid.uuid4()),
                display_name=github_login,
                is_active=True,
            )
            db.add(user)
            db.flush()

            account = GitHubAccount(
                user_id=user.id,
                github_user_id=github_user_id,
                login=github_login,
            )
            db.add(account)
            db.flush()

        # Save or update GitHub credentials.
        credential = db.scalar(
            select(OAuthCredential).where(
                OAuthCredential.github_account_id == account.id,
                OAuthCredential.provider == "github",
            )
        )

        encrypted_token = encryptor.encrypt(access_token)

        if credential:
            credential.encrypted_access_token = encrypted_token
            credential.scopes = token_data.get("scope", "").split(",")
        else:
            credential = OAuthCredential(
                github_account_id=account.id,
                provider="github",
                encrypted_access_token=encrypted_token,
                encrypted_refresh_token=None,
                scopes=token_data.get("scope", "").split(","),
                expires_at=None,
            )
            db.add(credential)

        db.flush()

        authenticated_user_id = user.id

    # Establish the authenticated DevOpsPilot session.
    request.session.clear()
    request.session["devopspilot_user_id"] = authenticated_user_id

    # Return to the MCP authorization request.
    return RedirectResponse(
        "/oauth/authorize/continue",
        status_code=303,
    )


@router.get("/oauth/authorize/continue")
def continue_authorization(
    request: Request,
    db: Session = Depends(get_db),
):
    user_id = request.session.get("devopspilot_user_id")

    if not user_id:
        raise HTTPException(401, "GitHub authentication required")

    pending = request.session.get("pending_oauth")

    if not pending:
        raise HTTPException(400, "Authorization request expired")

    user = db.get(User, user_id)

    if user is None or not user.is_active:
        raise HTTPException(401, "Invalid user")

    from app.database.models import MCPOAuthClient

    client = db.scalar(
        select(MCPOAuthClient).where(
            MCPOAuthClient.client_id == pending["client_id"],
            MCPOAuthClient.is_active.is_(True),
        )
    )

    if not client:
        raise HTTPException(400, "Invalid OAuth client")

    return HTMLResponse(
        f"""
        <html>
        <body>
            <h2>Authorize {client.client_name}</h2>
            <p>Signed in as {user.display_name}</p>
            <form method="post" action="/oauth/authorize/consent">
                <button type="submit" name="decision" value="approve">
                    Authorize
                </button>
                <button type="submit" name="decision" value="deny">
                    Deny
                </button>
            </form>
        </body>
        </html>
        """
    )

# --------------------------------------------------
# Request Schemas
# --------------------------------------------------


class ClientRegistrationRequest(BaseModel):
    client_name: str = Field(min_length=1, max_length=255)
    redirect_uris: list[str] = Field(min_length=1)

    grant_types: list[str] = Field(
        default_factory=lambda: [
            "authorization_code",
            "refresh_token",
        ]
    )

    response_types: list[str] = Field(default_factory=lambda: ["code"])

    token_endpoint_auth_method: str = "none"  # noqa: S105


# --------------------------------------------------
# OAuth Metadata
# --------------------------------------------------


@router.get("/.well-known/oauth-authorization-server")
def authorization_server_metadata(request: Request):
    settings = request.app.state.container.settings

    issuer = settings.oauth_issuer_url.rstrip("/")

    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/oauth/authorize",
        "token_endpoint": f"{issuer}/oauth/token",
        "registration_endpoint": f"{issuer}/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
        ],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [
            "repositories:read",
            "repositories:write",
        ],
    }


@router.get("/.well-known/oauth-protected-resource")
def protected_resource_metadata(request: Request):
    settings = request.app.state.container.settings

    return {
        "resource": settings.mcp_resource_url,
        "authorization_servers": [settings.oauth_issuer_url],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [
            "repositories:read",
            "repositories:write",
        ],
    }


# --------------------------------------------------
# Dynamic Client Registration
# --------------------------------------------------


@router.post("/oauth/register")
def register_client(
    payload: ClientRegistrationRequest,
    db: Session = Depends(get_db),
    oauth_service: MCPOAuthService = Depends(get_oauth_service),
):
    if payload.grant_types != [
        "authorization_code",
        "refresh_token",
    ]:
        raise HTTPException(400, "Unsupported grant types")

    if payload.response_types != ["code"]:
        raise HTTPException(400, "Unsupported response types")

    if payload.token_endpoint_auth_method != "none":  # noqa: S105
        raise HTTPException(
            400,
            "Only public clients are supported",
        )

    try:
        client = oauth_service.register_client(
            db=db,
            client_name=payload.client_name,
            redirect_uris=payload.redirect_uris,
        )

        return JSONResponse(
            status_code=201,
            content={
                "client_id": client.client_id,
                "client_name": client.client_name,
                "redirect_uris": client.redirect_uris,
                "grant_types": client.grant_types,
                "response_types": client.response_types,
                "token_endpoint_auth_method": "none",
            },
        )

    except OAuthError as exc:
        raise HTTPException(400, str(exc)) from exc


# --------------------------------------------------
# Authorization Endpoint
# --------------------------------------------------


@router.get("/oauth/authorize")
def authorize(
    request: Request,
    response_type: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str = "S256",
    state: str | None = None,
    db: Session = Depends(get_db),
):
    if response_type != "code":
        raise HTTPException(400, "Unsupported response type")

    from sqlalchemy import select

    from app.database.models import MCPOAuthClient

    client = db.scalar(
        select(MCPOAuthClient).where(
            MCPOAuthClient.client_id == client_id,
            MCPOAuthClient.is_active.is_(True),
        )
    )

    if not client:
        raise HTTPException(400, "Invalid client")

    if not request.session.get("devopspilot_user_id"):
        request.session["pending_oauth"] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
            "state": state,
        }

        return RedirectResponse(
            "/oauth/github/start",
            status_code=303,
        )

    if redirect_uri not in client.redirect_uris:
        raise HTTPException(400, "Invalid redirect URI")

    if code_challenge_method != "S256":
        raise HTTPException(400, "S256 PKCE required")

    if not code_challenge:
        raise HTTPException(400, "PKCE challenge required")

    # Escape values before inserting them into HTML.
    safe_client_name = escape(client.client_name)
    safe_client_id = escape(client_id, quote=True)
    safe_redirect_uri = escape(redirect_uri, quote=True)
    safe_code_challenge = escape(code_challenge, quote=True)
    safe_state = escape(state or "", quote=True)

    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>DevOpsPilot Authorization</title>
    </head>
    <body>
        <h2>Authorize {safe_client_name}</h2>

        <p>
            This application wants permission to access
            your DevOpsPilot account.
        </p>

        <form method="post" action="/oauth/authorize/consent">

            <input
                type="hidden"
                name="client_id"
                value="{safe_client_id}"
            >

            <input
                type="hidden"
                name="redirect_uri"
                value="{safe_redirect_uri}"
            >

            <input
                type="hidden"
                name="code_challenge"
                value="{safe_code_challenge}"
            >

            <input
                type="hidden"
                name="state"
                value="{safe_state}"
            >

            <button
                type="submit"
                name="decision"
                value="approve"
            >
                Authorize
            </button>

            <button
                type="submit"
                name="decision"
                value="deny"
            >
                Deny
            </button>

        </form>
    </body>
    </html>
    """

    # Persist pending authorization request.
    request.session["pending_oauth"] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "state": state,
    }

    return HTMLResponse(html)


# --------------------------------------------------
# Authorization Consent
# --------------------------------------------------


@router.post("/oauth/authorize/consent")
def authorize_consent(
    request: Request,
    decision: str = Form(...),
    user_id: str = Depends(get_authenticated_user),
    db: Session = Depends(get_db),
    oauth_service: MCPOAuthService = Depends(get_oauth_service),
):
    pending = request.session.pop("pending_oauth", None)

    if not pending:
        raise HTTPException(
            400,
            "Authorization request expired",
        )

    client_id = pending["client_id"]
    redirect_uri = pending["redirect_uri"]
    state = pending.get("state")

    if decision != "approve":
        params = {"error": "access_denied"}

        if state:
            params["state"] = state

        return RedirectResponse(
            f"{redirect_uri}?{urlencode(params)}",
            status_code=303,
        )

    try:
        code = oauth_service.create_authorization_code(
            db=db,
            client_id=client_id,
            user_id=user_id,
            redirect_uri=redirect_uri,
            code_challenge=pending["code_challenge"],
            code_challenge_method="S256",
            scopes=["repositories:read"],
        )

        params = {"code": code}

        if state:
            params["state"] = state

        return RedirectResponse(
            f"{redirect_uri}?{urlencode(params)}",
            status_code=303,
        )

    except OAuthError as exc:
        raise HTTPException(400, str(exc)) from exc


# --------------------------------------------------
# Token Endpoint
# --------------------------------------------------


@router.post("/oauth/token")
def token(
    grant_type: str = Form(...),
    client_id: str = Form(...),
    code: str | None = Form(None),
    redirect_uri: str | None = Form(None),
    code_verifier: str | None = Form(None),
    refresh_token: str | None = Form(None),
    db: Session = Depends(get_db),
    oauth_service: MCPOAuthService = Depends(get_oauth_service),
):
    try:
        # Authorization Code Grant
        if grant_type == "authorization_code":
            if not all(
                [
                    code,
                    redirect_uri,
                    code_verifier,
                ]
            ):
                raise HTTPException(
                    400,
                    "Missing authorization parameters",
                )

            return oauth_service.exchange_authorization_code(
                db=db,
                code=code,
                client_id=client_id,
                redirect_uri=redirect_uri,
                code_verifier=code_verifier,
            )

        # Refresh Token Grant
        if grant_type == "refresh_token":
            if not refresh_token:
                raise HTTPException(
                    400,
                    "Refresh token required",
                )

            return oauth_service.refresh_access_token(
                db=db,
                refresh_token=refresh_token,
                client_id=client_id,
            )

        raise HTTPException(
            400,
            "Unsupported grant type",
        )

    except OAuthError as exc:
        raise HTTPException(400, str(exc)) from exc
