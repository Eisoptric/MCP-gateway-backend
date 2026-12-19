from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from app.core.rate_limit import code_check_allowed, reauth_allowed
from app.features.identity.auth.controllers.deps import CurrentUser, SessionDep
from app.features.identity.auth.controllers.session_cookie import COOKIE_NAME
from app.features.identity.auth.services.auth_service import auth_service, verify_password
from app.features.identity.auth.services.mfa import mfa_service
from app.features.identity.auth.services.passkeys import passkey_service
from app.models import User
from app.schemas import (
    LocaleRequest,
    MfaCodeRequest,
    MfaStatus,
    PasskeyCreateRequest,
    PasskeyRead,
    ReauthRequest,
)
from app.shared.threads import in_thread

router = APIRouter()
_bearer = HTTPBearer(auto_error=False)


class TotpSetupRead(BaseModel):
    secret: str
    otpauth_url: str
    backup_codes: list[str]


class TotpConfirmRequest(BaseModel):
    code: str


def presented_token(request: Request, creds: HTTPAuthorizationCredentials | None) -> str:
    if creds is not None and creds.scheme.lower() == "bearer":
        return creds.credentials
    return request.cookies.get(COOKIE_NAME, "")


async def require_code_check(request: Request, subject: str | None = None) -> None:
    if not await code_check_allowed(request, subject):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many attempts",
            headers={"Retry-After": "600"},
        )


async def _require_step_up(
    request: Request, session: SessionDep, creds: HTTPAuthorizationCredentials | None
) -> None:
    """Adding a factor needs the same fresh sign-in as removing one."""
    await auth_service.require_recent_auth(session, presented_token(request, creds))


@router.post("/totp/setup", response_model=TotpSetupRead)
async def totp_setup(
    request: Request,
    user: CurrentUser,
    session: SessionDep,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
):
    from app.features.identity.auth.services.totp import begin_setup

    await _require_step_up(request, session, creds)
    return await begin_setup(session, user)


@router.post("/totp/confirm", status_code=204)
async def totp_confirm(
    body: TotpConfirmRequest,
    request: Request,
    user: CurrentUser,
    session: SessionDep,
    background: BackgroundTasks,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
):
    from app.features.identity.auth.controllers import auth as _auth_mod
    from app.features.identity.auth.services.totp import confirm_setup

    await require_code_check(request, user.id)
    await _require_step_up(request, session, creds)
    await confirm_setup(session, user, body.code)
    background.add_task(_auth_mod.send_factor_added, user.email, "totp", user.locale)


@router.post("/totp/verify", status_code=204)
async def totp_verify(body: TotpConfirmRequest, request: Request, user: CurrentUser, session: SessionDep):
    from app.features.identity.auth.services.totp import verify_user_totp

    await require_code_check(request, user.id)
    await verify_user_totp(session, user, body.code)


@router.get("/mfa", response_model=MfaStatus)
async def mfa_status(user: CurrentUser, session: SessionDep):
    records = await passkey_service.list_passkeys(session, user)
    return MfaStatus(
        email_mfa=user.email_mfa,
        totp=bool(user.totp_enabled and user.totp_secret),
        passkeys=[PasskeyRead(id=item.id, created_at=item.created_at) for item in records],
    )


@router.post("/mfa/email/code", status_code=204)
async def mfa_email_code(
    user: CurrentUser,
    session: SessionDep,
    _body: LocaleRequest | None = None,
):
    from app.features.identity.auth.controllers import auth as _auth_mod

    code = await mfa_service.request_email_mfa(session, user)
    try:
        await _auth_mod.send_login_code(user.email, code, user.locale)
    except HTTPException:
        await mfa_service.discard_email_mfa(session, user)
        raise


@router.post("/mfa/email", status_code=204)
async def mfa_email_enable(body: MfaCodeRequest, request: Request, user: CurrentUser, session: SessionDep):
    await require_code_check(request, user.id)
    await mfa_service.enable_email_mfa(session, user, body.code)


@router.delete("/mfa/email", status_code=204)
async def mfa_email_disable(
    request: Request,
    user: CurrentUser,
    session: SessionDep,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
):
    await auth_service.require_recent_auth(session, presented_token(request, creds))
    await mfa_service.disable_email_mfa(session, user)


@router.post("/passkeys/options")
async def passkey_options(
    request: Request,
    user: CurrentUser,
    session: SessionDep,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
):
    await _require_step_up(request, session, creds)
    return await passkey_service.registration_options(session, request, user)


@router.post("/passkeys", response_model=PasskeyRead, status_code=201)
async def create_passkey(
    body: PasskeyCreateRequest,
    request: Request,
    user: CurrentUser,
    session: SessionDep,
    background: BackgroundTasks,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
):
    from app.features.identity.auth.controllers import auth as _auth_mod

    await _require_step_up(request, session, creds)
    record = await passkey_service.register(session, request, user, body.credential)
    background.add_task(_auth_mod.send_factor_added, user.email, "passkey", user.locale)
    return PasskeyRead(id=record.id, created_at=record.created_at)


@router.delete("/passkeys/{passkey_id}", status_code=204)
async def delete_passkey(
    passkey_id: str,
    request: Request,
    user: CurrentUser,
    session: SessionDep,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
):
    await auth_service.require_recent_auth(session, presented_token(request, creds))
    await passkey_service.delete(session, user, passkey_id)


@router.post("/reauth", status_code=204)
async def reauthenticate(
    body: ReauthRequest,
    request: Request,
    user: CurrentUser,
    session: SessionDep,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
):
    token = presented_token(request, creds)
    if not await reauth_allowed(user.id):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many attempts",
            headers={"Retry-After": "900"},
        )
    if body.credential:
        await passkey_service.reauth_verify(session, request, user, body.credential)
    elif body.password or body.code:
        factor = await _step_up_factor(session, user)
        if factor == "passkey":
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                {"message": "Confirm with your passkey", "second_factor": "passkey"},
            )
        if factor == "totp" and not (body.totp_code or "").strip():
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                {"message": "Enter the code from your authenticator app", "second_factor": "totp"},
            )
        if factor == "email" and not body.password:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                {"message": "Enter your password as well as the emailed code", "second_factor": "email"},
            )
        if body.password:
            if not await in_thread(verify_password, body.password, user.password_hash):
                raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Current password is incorrect")
        if factor == "email":
            if not (body.code or "").strip():
                await _send_step_up_code(session, user)
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN,
                    {"message": "Enter the code we emailed you", "second_factor": "email"},
                )
            await require_code_check(request, user.id)
            await mfa_service.consume_reauth_code(session, user, body.code or "")
        if factor == "totp":
            from app.features.identity.auth.services.totp import verify_user_totp

            await require_code_check(request, user.id)
            await verify_user_totp(session, user, body.totp_code or "")
        if not body.password:
            await require_code_check(request, user.id)
            await mfa_service.consume_reauth_code(session, user, body.code or "")
    else:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Reauthentication required")
    await auth_service.mark_session_authenticated(session, token)


async def _step_up_factor(session, user: User) -> str | None:
    if user.totp_enabled and user.totp_secret:
        return "totp"
    if await mfa_service.has_strong_factor(session, user):
        return "passkey"
    if user.email_mfa:
        return "email"
    return None


async def _send_step_up_code(session, user: User) -> None:
    from app.db.database import error_side_effect
    from app.features.identity.auth.controllers import auth as _auth_mod

    email = user.email
    locale = user.locale
    async with error_side_effect(session) as target:
        fresh_user = await target.get(User, user.id)
        if fresh_user is None:
            return
        try:
            code = await mfa_service.request_reauth_code(target, fresh_user)
        except HTTPException as exc:
            if exc.status_code == status.HTTP_429_TOO_MANY_REQUESTS:
                return
            raise
        await _auth_mod.send_reauth_code(email, code, locale)


@router.post("/reauth/email/code", status_code=204)
async def reauth_email_code(user: CurrentUser, session: SessionDep):
    from app.features.identity.auth.controllers import auth as _auth_mod

    code = await mfa_service.request_reauth_code(session, user)
    try:
        await _auth_mod.send_reauth_code(user.email, code, user.locale)
    except HTTPException:
        await mfa_service.discard_reauth_code(session, user)
        raise


@router.post("/reauth/passkey/options")
async def reauth_passkey_options(request: Request, user: CurrentUser, session: SessionDep):
    return await passkey_service.reauth_options(session, request, user)
