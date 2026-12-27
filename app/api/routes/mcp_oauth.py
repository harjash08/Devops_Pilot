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
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import MCPOAuthClient, User
from app.services.mcp_oauth_service import MCPOAuthService, OAuthError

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


@router.get("/oauth/authorize/continue")
def continue_authorization(
    request: Request,
    db: Session = Depends(get_db),
):
    user_id = request.session.get("devopspilot_user_id")
    pending = request.session.get("pending_oauth")

    if not user_id:
        raise HTTPException(401, "GitHub authentication required")
    if not pending:
        raise HTTPException(400, "Authorization request expired")

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        request.session.pop("devopspilot_user_id", None)
        raise HTTPException(401, "Invalid or inactive user")

    client = db.scalar(
        select(MCPOAuthClient).where(
            MCPOAuthClient.client_id == pending["client_id"],
            MCPOAuthClient.is_active.is_(True),
        )
    )
    if client is None:
        raise HTTPException(400, "Invalid OAuth client")
    if pending["redirect_uri"] not in (client.redirect_uris or []):
        raise HTTPException(400, "Invalid redirect URI")

    safe_client_name = escape(client.client_name)
    safe_display_name = escape(user.display_name or "GitHub user")

    return HTMLResponse(
        f"""<!DOCTYPE html>
<html><head><title>DevOpsPilot authorization</title></head>
<body>
    <h2>Authorize {safe_client_name}</h2>
    <p>Signed in as {safe_display_name}</p>
    <p>This application wants permission to access your DevOpsPilot account.</p>
    <form method="post" action="/oauth/authorize/consent">
        <button type="submit" name="decision" value="approve">Authorize</button>
        <button type="submit" name="decision" value="deny">Deny</button>
    </form>
</body></html>"""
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
    resource: str | None = None,
    scope: str | None = None,
):
    # Validate the OAuth request BEFORE redirecting the user to GitHub.
    if response_type != "code":
        raise HTTPException(400, "Unsupported response type")
    if code_challenge_method != "S256":
        raise HTTPException(400, "S256 PKCE required")
    if not code_challenge:
        raise HTTPException(400, "PKCE challenge required")

    client = db.scalar(
        select(MCPOAuthClient).where(
            MCPOAuthClient.client_id == client_id,
            MCPOAuthClient.is_active.is_(True),
        )
    )
    if client is None:
        raise HTTPException(400, "Invalid OAuth client")
    if redirect_uri not in (client.redirect_uris or []):
        raise HTTPException(400, "Invalid redirect URI")

    # Keep the complete authorization request while GitHub OAuth runs.
    request.session["pending_oauth"] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method,
        "resource": resource,
        "scope": scope,
    }

    user_id = request.session.get("devopspilot_user_id")
    if not user_id:
        return RedirectResponse("/auth/github/login", status_code=303)

    return RedirectResponse("/oauth/authorize/continue", status_code=303)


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
    pending = request.session.get("pending_oauth")
    if not pending:
        raise HTTPException(400, "Authorization request expired")

    client_id = pending["client_id"]
    redirect_uri = pending["redirect_uri"]
    state = pending.get("state")

    client = db.scalar(
        select(MCPOAuthClient).where(
            MCPOAuthClient.client_id == client_id,
            MCPOAuthClient.is_active.is_(True),
        )
    )
    if client is None or redirect_uri not in (client.redirect_uris or []):
        raise HTTPException(400, "Invalid OAuth client or redirect URI")

    request.session.pop("pending_oauth", None)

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
            scopes=(pending.get("scope") or "repositories:read").split(),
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
