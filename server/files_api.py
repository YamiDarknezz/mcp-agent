"""HTTP boundary for encrypted file sharing and burn-after-read secret bundles."""

import asyncio
from typing import Annotated

from fastapi import APIRouter, Request
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel, ConfigDict, Field, UUID4
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from starlette.responses import JSONResponse

from server import files, identity

router = APIRouter()
_HEADERS = {"Cache-Control": "no-store"}
_PROOF = Annotated[str, Field(min_length=40, max_length=3500)]


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Authorized(_Request):
    device_id: UUID4
    proof: _PROOF


class UploadFileRequest(Authorized):
    channel_id: UUID4
    key_id: UUID4 | None = None
    meta_nonce: str = Field(min_length=16, max_length=32)
    encrypted_metadata: str = Field(min_length=22, max_length=12000)
    dek_nonce: str = Field(min_length=16, max_length=32)
    wrapped_dek: str = Field(min_length=64, max_length=1024)
    ciphertext: str = Field(min_length=22)
    expires_in: int | None = Field(default=None, ge=60, le=30 * 86400)


class ListFilesRequest(Authorized):
    channel_id: UUID4
    limit: int = Field(default=30, ge=1, le=100)


class DownloadFileRequest(Authorized):
    channel_id: UUID4
    file_id: UUID4


class SendSecretRequest(Authorized):
    secret_id: UUID4 | None = None
    channel_id: UUID4
    recipient_device_id: UUID4
    variable_names: list[str] = Field(default_factory=list, max_length=128)
    envelope: str = Field(min_length=80, max_length=4096)
    nonce: str = Field(min_length=16, max_length=32)
    ciphertext: str = Field(min_length=22, max_length=131072)
    expires_in: int | None = Field(default=None, ge=files.MIN_SECRET_TTL, le=files.MAX_SECRET_TTL)


class ReceiveSecretRequest(Authorized):
    secret_id: UUID4


def error(status: int) -> JSONResponse:
    return JSONResponse({"status": "rejected"}, status_code=status, headers=_HEADERS)


async def _run(request: Request, body, action, timeout: int = 15):
    try:
        async with asyncio.timeout(timeout):
            async with request.app.state.engine.begin() as conn:
                summary = await identity.authenticate_workspace(
                    conn, body.device_id, body.proof, request.app.state.public_url,
                )
                result = await action(conn, summary["account_id"], body)
    except identity.Denied as denied:
        return error(denied.status)
    except (ValueError, TypeError):
        return error(422)
    except IntegrityError:
        return error(409)
    except (OSError, SQLAlchemyError, TimeoutError):
        return error(503)
    return JSONResponse(jsonable_encoder(result), headers=_HEADERS)


@router.post("/v1/files/upload")
async def upload_file(body: UploadFileRequest, request: Request):
    return await _run(request, body, files.upload_file, timeout=30)


@router.post("/v1/files/list")
async def list_files(body: ListFilesRequest, request: Request):
    return await _run(request, body, files.list_files)


@router.post("/v1/files/download")
async def download_file(body: DownloadFileRequest, request: Request):
    return await _run(request, body, files.download_file, timeout=30)


@router.post("/v1/secrets/send")
async def send_secret(body: SendSecretRequest, request: Request):
    return await _run(request, body, files.send_secret)


@router.post("/v1/secrets/pending")
async def pending_secrets(body: Authorized, request: Request):
    return await _run(
        request, body,
        lambda conn, user, payload: files.pending_secrets(conn, user, payload.device_id),
    )


@router.post("/v1/secrets/receive")
async def receive_secret(body: ReceiveSecretRequest, request: Request):
    return await _run(
        request, body,
        lambda conn, user, payload: files.receive_secret(conn, user, payload.device_id, payload.secret_id),
    )
