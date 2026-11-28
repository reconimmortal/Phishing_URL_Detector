"""FastAPI endpoints for single and batch URL triage."""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Annotated

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from detector.config import get_settings
from detector.features import defang_text, defang_url
from detector.logging_config import configure_logging
from detector.verdict import scan_url

MAX_BODY_BYTES = 1_000_000
MAX_BATCH_SIZE = 50
MAX_URL_LENGTH = 4096

@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_logging()
    yield


app = FastAPI(title="Phishing URL Detector", version="2.0", lifespan=lifespan)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: Annotated[str, Field(min_length=1, max_length=MAX_URL_LENGTH)]


class BatchScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    urls: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=MAX_URL_LENGTH)]],
        Field(min_length=1, max_length=MAX_BATCH_SIZE),
    ]


@app.middleware("http")
async def limit_request_size(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_BODY_BYTES:
                return JSONResponse(status_code=413, content={"detail": "Request body too large."})
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length."})
    return await call_next(request)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_request: Request, error: RequestValidationError):
    details = [
        {
            "location": list(item.get("loc", ())),
            "message": item.get("msg", "Invalid request."),
            "type": item.get("type", "validation_error"),
        }
        for item in error.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": details})


def _scan(url: str) -> dict:
    try:
        return scan_url(url, enrich=get_settings().enrichment_enabled).to_dict()
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


def _scan_batch_item(url: str) -> dict:
    try:
        return _scan(url)
    except HTTPException as error:
        try:
            safe_url = defang_url(url)
        except ValueError:
            safe_url = defang_text(url)
        return {
            "url": safe_url,
            "defanged_url": safe_url,
            "label": "ERROR",
            "risk_score": 0,
            "reasons": [str(error.detail)],
            "evidence": {},
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }


@app.post("/scan")
def scan(request: ScanRequest) -> dict:
    return _scan(request.url)


@app.post("/scan/batch")
def scan_batch(request: BatchScanRequest) -> dict:
    return {"results": [_scan_batch_item(url) for url in request.urls]}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
