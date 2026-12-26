# """Supplementary GitHub OAuth start endpoint with CSRF state generation."""

# from __future__ import annotations

# import secrets
# from urllib.parse import urlencode

# from fastapi import APIRouter, Depends, HTTPException

# from app.api.dependencies import get_container
# from app.services.container import ServiceContainer

# router = APIRouter(prefix="/auth", tags=["auth"])


# @router.get("/github/start")
# async def github_oauth_start(
#     container: ServiceContainer = Depends(get_container),  # noqa: B008
# ) -> dict[str, str]:
#     """Generate a GitHub OAuth authorization URL with a random CSRF state parameter."""
#     cfg = container.settings
#     if not cfg.github_client_id or not cfg.github_redirect_uri:
#         raise HTTPException(
#             status_code=501,
#             detail="GitHub OAuth is not configured. Set GITHUB_CLIENT_ID and GITHUB_REDIRECT_URI.",
#         )
#     state = secrets.token_urlsafe(32)
#     params = urlencode(
#         {
#             "client_id": cfg.github_client_id,
#             "redirect_uri": cfg.github_redirect_uri,
#             "scope": "repo read:org",
#             "state": state,
#         }
#     )
#     return {
#         "authorization_url": f"https://github.com/login/oauth/authorize?{params}",
#         "state": state,
#     }


# from __future__ import annotations

# import secrets
# from urllib.parse import urlencode

# import httpx
# from fastapi import APIRouter, Depends, HTTPException, Request
# from fastapi.responses import RedirectResponse

# from app.api.dependencies import get_container
# from app.services.container import ServiceContainer

# router = APIRouter(prefix="/auth", tags=["auth"])

# GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
# GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
# GITHUB_USER_URL = "https://api.github.com/user"


# @router.get("/github/start")
# async def github_oauth_start(
#     request: Request,
#     container: ServiceContainer = Depends(get_container),
# ):
#     settings = container.settings

#     if not settings.github_client_id:
#         raise HTTPException(500, "GitHub OAuth is not configured")

#     state = secrets.token_urlsafe(32)

#     params = {
#         "client_id": settings.github_client_id,
#         "redirect_uri": settings.github_redirect_uri,
#         "state": state,
#     }

#     response = RedirectResponse(
#         f"{GITHUB_AUTHORIZE_URL}?{urlencode(params)}"
#     )

#     response.set_cookie(
#         key="github_oauth_state",
#         value=state,
#         httponly=True,
#         secure=False,  # Set True in production with HTTPS
#         samesite="lax",
#         max_age=600,
#     )

#     return response


# @router.get("/github/callback")
# async def github_oauth_callback(
#     request: Request,
#     code: str | None = None,
#     state: str | None = None,
#     container: ServiceContainer = Depends(get_container),
# ):
#     settings = container.settings

#     saved_state = request.cookies.get("github_oauth_state")

#     if not state or not saved_state or not secrets.compare_digest(
#         state, saved_state
#     ):
#         raise HTTPException(400, "Invalid OAuth state")

#     if not code:
#         raise HTTPException(400, "Missing authorization code")

#     async with httpx.AsyncClient(timeout=30.0) as client:
#         token_response = await client.post(
#             GITHUB_TOKEN_URL,
#             headers={"Accept": "application/json"},
#             data={
#                 "client_id": settings.github_client_id,
#                 "client_secret": settings.github_client_secret,
#                 "code": code,
#                 "redirect_uri": settings.github_redirect_uri,
#             },
#         )

#         if token_response.status_code != 200:
#             raise HTTPException(502, "GitHub token exchange failed")

#         token_data = token_response.json()

#         access_token = token_data.get("access_token")

#         if not access_token:
#             raise HTTPException(400, "GitHub authorization failed")

#         profile_response = await client.get(
#             GITHUB_USER_URL,
#             headers={
#                 "Authorization": f"Bearer {access_token}",
#                 "Accept": "application/vnd.github+json",
#             },
#         )

#         if profile_response.status_code != 200:
#             raise HTTPException(502, "Unable to fetch GitHub profile")

#         profile = profile_response.json()

#     response = {
#         "message": "GitHub authentication successful",
#         "github_user_id": profile["id"],
#         "github_username": profile["login"],
#     }

#     redirect = RedirectResponse(
#         url="/",
#         status_code=303,
#     )
#     redirect.delete_cookie("github_oauth_state")

#     # Do not expose access_token in the response.
#     # Database persistence will be added in the next implementation step.

#     return {
#         **response,
#         "authentication": "successful",
#     }


# @router.get("/github/setup")
# async def github_app_setup(
#     installation_id: int,
#     setup_action: str | None = None,
# ):
#     return {
#         "message": "GitHub App installation callback received",
#         "installation_id": installation_id,
#         "setup_action": setup_action,
#     }



"""GitHub OAuth authentication and GitHub App setup routes."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from fastapi import Header
from app.security.authentication import AuthContext, verify_bearer_token
from app.core.exceptions import AuthenticationError
import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select

from app.api.dependencies import get_auth_context, get_container
from app.database.models import GitHubAccount, OAuthCredential, User
from app.security.authentication import AuthContext
from app.security.encryption import SecretEncryptor
from app.services.container import ServiceContainer

router = APIRouter(prefix="/auth", tags=["auth"])

GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_USER_URL = "https://api.github.com/user"

OAUTH_STATE_COOKIE = "github_oauth_state"
OAUTH_STATE_EXPIRY_MINUTES = 10


def create_oauth_state(user_id: str, secret_key: str) -> str:
    """Create a signed, short-lived OAuth state token."""

    now = datetime.now(UTC)

    payload = {
        "sub": user_id,
        "purpose": "github_oauth",
        "nonce": secrets.token_urlsafe(32),
        "iat": now,
        "exp": now + timedelta(minutes=OAUTH_STATE_EXPIRY_MINUTES),
    }

    return jwt.encode(payload, secret_key, algorithm="HS256")


def verify_oauth_state(state: str, secret_key: str) -> str:
    """Validate OAuth state and return the local DevOpsPilot user ID."""

    try:
        payload = jwt.decode(
            state,
            secret_key,
            algorithms=["HS256"],
            options={"require": ["sub", "exp", "iat", "nonce"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid or expired GitHub OAuth state.",
        ) from exc

    if payload.get("purpose") != "github_oauth":
        raise HTTPException(
            status_code=400,
            detail="Invalid OAuth state purpose.",
        )

    user_id = str(payload.get("sub", "")).strip()

    if not user_id:
        raise HTTPException(
            status_code=400,
            detail="Invalid user identity in OAuth state.",
        )

    return user_id

@router.get("/github/start")
async def github_oauth_start(
    request: Request,
    authorization: str | None = Header(default=None),
    container: ServiceContainer = Depends(get_container),
):
    """Start GitHub OAuth for an authenticated DevOpsPilot user."""
    
    settings = container.settings

    if not authorization and settings.app_env == "development":
        auth = AuthContext(user_id="local-dev")
    else:
        try:
            auth = verify_bearer_token(
                authorization,
                settings,
            )
        except AuthenticationError as exc:
            raise HTTPException(
                status_code=401,
                detail=exc.message,
            ) from exc

    if not settings.github_client_id or not settings.github_client_secret:
        raise HTTPException(
            status_code=500,
            detail="GitHub OAuth credentials are not configured.",
        )

    if not settings.github_redirect_uri:
        raise HTTPException(
            status_code=500,
            detail="GITHUB_REDIRECT_URI is not configured.",
        )

    if not settings.jwt_secret_key:
        raise HTTPException(
            status_code=500,
            detail="JWT_SECRET_KEY is required for OAuth state signing.",
        )

    if auth.user_id == "api-client":
        raise HTTPException(
            status_code=403,
            detail="GitHub OAuth requires a user-specific DevOpsPilot identity.",
        )

    # Verify the authenticated DevOpsPilot user.
    with container.db.session() as session:
        user = session.get(User, auth.user_id)

        # Automatically create the local development user.
        if user is None and settings.app_env == "development":
            if auth.user_id == "local-dev":
                user = User(
                    id="local-dev",
                    display_name="Local Developer",
                    is_active=True,
                )
                session.add(user)
                session.flush()

        if user is None or not user.is_active:
            raise HTTPException(
                status_code=401,
                detail="DevOpsPilot user not found or inactive.",
            )

    state = create_oauth_state(
        user_id=auth.user_id,
        secret_key=settings.jwt_secret_key,
    )

    params = {
        "client_id": settings.github_client_id,
        "redirect_uri": settings.github_redirect_uri,
        "scope": "repo read:org",
        "state": state,
    }

    response = RedirectResponse(
        url=f"{GITHUB_AUTHORIZE_URL}?{urlencode(params)}",
        status_code=302,
    )

    response.set_cookie(
        key=OAUTH_STATE_COOKIE,
        value=state,
        httponly=True,
        secure=settings.app_env == "production",
        samesite="lax",
        max_age=OAUTH_STATE_EXPIRY_MINUTES * 60,
        path="/auth/github",
    )

    return response


@router.get("/github/callback")
async def github_oauth_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    container: ServiceContainer = Depends(get_container),
):
    """Handle GitHub OAuth callback and persist encrypted credentials."""

    settings = container.settings

    if error:
        raise HTTPException(
            status_code=400,
            detail=f"GitHub authorization was not completed: {error}",
        )

    if not code:
        raise HTTPException(
            status_code=400,
            detail="Missing GitHub authorization code.",
        )

    if not state:
        raise HTTPException(
            status_code=400,
            detail="Missing OAuth state.",
        )

    if not settings.jwt_secret_key:
        raise HTTPException(
            status_code=500,
            detail="JWT_SECRET_KEY is not configured.",
        )

    if not settings.encryption_key:
        raise HTTPException(
            status_code=500,
            detail="ENCRYPTION_KEY is not configured.",
        )

    # Validate browser cookie against the callback state.
    saved_state = request.cookies.get(OAUTH_STATE_COOKIE)

    if not saved_state or not secrets.compare_digest(state, saved_state):
        raise HTTPException(
            status_code=400,
            detail="Invalid OAuth state cookie.",
        )

    # Recover the local DevOpsPilot user from the signed state.
    local_user_id = verify_oauth_state(
        state=state,
        secret_key=settings.jwt_secret_key,
    )

    # Exchange authorization code for GitHub access token.
    async with httpx.AsyncClient(timeout=30.0) as client:
        try:
            token_response = await client.post(
                GITHUB_TOKEN_URL,
                headers={"Accept": "application/json"},
                data={
                    "client_id": settings.github_client_id,
                    "client_secret": settings.github_client_secret,
                    "code": code,
                    "redirect_uri": settings.github_redirect_uri,
                },
            )
            token_response.raise_for_status()

        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=502,
                detail="GitHub token exchange failed.",
            ) from exc

        token_data = token_response.json()

        access_token = token_data.get("access_token")

        if not access_token:
            raise HTTPException(
                status_code=400,
                detail="GitHub did not return an access token.",
            )

        # Fetch the authenticated GitHub profile.
        try:
            profile_response = await client.get(
                GITHUB_USER_URL,
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
            profile_response.raise_for_status()

        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=502,
                detail="Unable to fetch GitHub profile.",
            ) from exc

        profile = profile_response.json()

    github_user_id = str(profile.get("id", ""))
    github_login = str(profile.get("login", ""))

    if not github_user_id or not github_login:
        raise HTTPException(
            status_code=502,
            detail="GitHub returned an incomplete profile.",
        )

    # Encrypt tokens before database persistence.
    encryptor = SecretEncryptor(settings.encryption_key)

    encrypted_access_token = encryptor.encrypt(access_token)

    refresh_token = token_data.get("refresh_token")
    encrypted_refresh_token = (
        encryptor.encrypt(refresh_token) if refresh_token else None
    )

    scopes = token_data.get("scope")

    expires_at = None
    expires_in = token_data.get("expires_in")

    if expires_in:
        expires_at = datetime.now(UTC) + timedelta(seconds=int(expires_in))

    # Persist GitHub account and credentials transactionally.
    with container.db.session() as session:

        local_user = session.get(User, local_user_id)

        if local_user is None or not local_user.is_active:
            raise HTTPException(
                status_code=401,
                detail="DevOpsPilot user not found or inactive.",
            )

        github_account = session.execute(
            select(GitHubAccount).where(
                GitHubAccount.github_user_id == github_user_id
            )
        ).scalar_one_or_none()

        if github_account is None:
            github_account = GitHubAccount(
                user_id=local_user_id,
                github_user_id=github_user_id,
                login=github_login,
            )
            session.add(github_account)
            session.flush()

        elif github_account.user_id != local_user_id:
            raise HTTPException(
                status_code=409,
                detail="This GitHub account is already connected to another DevOpsPilot user.",
            )

        else:
            github_account.login = github_login

        credential = session.execute(
            select(OAuthCredential).where(
                OAuthCredential.github_account_id == github_account.id,
                OAuthCredential.provider == "github",
            )
        ).scalar_one_or_none()

        if credential is None:
            credential = OAuthCredential(
                github_account_id=github_account.id,
                provider="github",
                encrypted_access_token=encrypted_access_token,
                encrypted_refresh_token=encrypted_refresh_token,
                scopes=scopes,
                expires_at=expires_at,
            )
            session.add(credential)

        else:
            credential.encrypted_access_token = encrypted_access_token
            credential.encrypted_refresh_token = encrypted_refresh_token
            credential.scopes = scopes
            credential.expires_at = expires_at

        session.flush()

    # Clear the OAuth state cookie after successful authentication.
    response = JSONResponse(
        content={
            "message": "GitHub authentication successful.",
            "github_account": {
                "github_user_id": github_user_id,
                "username": github_login,
            },
            "credentials_saved": True,
            "token_encrypted": True,
        }
    )

    response.delete_cookie(
        key=OAUTH_STATE_COOKIE,
        path="/auth/github",
        httponly=True,
        secure=settings.app_env == "production",
        samesite="lax",
    )

    return response


@router.get("/github/setup")
async def github_app_setup(
    installation_id: int,
    setup_action: str | None = None,
):
    """Receive GitHub App installation callback."""

    return {
        "message": "GitHub App installation callback received.",
        "installation_id": installation_id,
        "setup_action": setup_action,
        "status": "received",
        "note": "Installation persistence will be implemented with the GitHub installation model.",
    }