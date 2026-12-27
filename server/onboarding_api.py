"""Public onboarding page and one-command installers (no auth, no secrets)."""

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, PlainTextResponse

from server import onboarding

router = APIRouter()
_HEADERS = {"Cache-Control": "no-store"}


@router.get("/onboard", response_class=HTMLResponse)
async def onboard(request: Request):
    return HTMLResponse(
        onboarding.page(request.app.state.public_url), headers=_HEADERS
    )


@router.get("/onboard/install.ps1", response_class=PlainTextResponse)
async def install_ps1(request: Request):
    return PlainTextResponse(
        onboarding.install_ps1(request.app.state.public_url), headers=_HEADERS
    )


@router.get("/onboard/install.sh", response_class=PlainTextResponse)
async def install_sh(request: Request):
    return PlainTextResponse(
        onboarding.install_sh(request.app.state.public_url), headers=_HEADERS
    )
