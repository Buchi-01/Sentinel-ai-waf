"""
api/routes.py

Management / observability API surface: manual scanning (attack replay
simulator target), statistics, log export, whitelist/blacklist
administration, false-positive review, and model version info.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse

from ai_engine.feature_builder import FeatureBuilder
from ai_engine.pipeline import get_pipeline
from api.schemas import (
    FalsePositiveRequest,
    IPListRequest,
    ModelVersionInfo,
    PQCDecryptRequest,
    PQCEncryptedPayloadResponse,
    PQCPublicKeyResponse,
    PQCSecureExportRequest,
    ScanRequest,
    ScanResponse,
    StatsResponse,
)
from intelligence.pqc_security import EncryptedPayload, get_pqc_manager
from storage.database import get_database
from storage.logger import RequestLogWriter, get_logger
from storage.firebase_logger import log_to_firebase

router = APIRouter()
logger = get_logger("sentinel.routes")


@router.get("/health", tags=["system"])
def health_check() -> dict:
    return {"status": "ok", "service": "SentinelAI-WAF"}


@router.post("/api/v1/scan", response_model=ScanResponse, tags=["detection"])
def scan_request(payload: ScanRequest) -> ScanResponse:
    """Manually scan an arbitrary request -- powers the attack replay
    simulator and lets a caller test payloads without hitting a real route."""
    pipeline = get_pipeline()
    raw_request = FeatureBuilder.from_http_components(
        method=payload.method,
        url=payload.url,
        headers=payload.headers,
        cookies=payload.cookies,
        body=payload.body,
        client_ip=payload.client_ip,
    )
    outcome = pipeline.run(raw_request)
    result = outcome.to_dict()

    log_writer = RequestLogWriter()
    log_writer.write(
        client_ip=payload.client_ip,
        method=payload.method,
        path=raw_request.path,
        query_string=raw_request.query_string,
        predicted_class=outcome.predicted_class,
        confidence=outcome.confidence,
        assessment_dict=result,
        triggered_rules=outcome.triggered_rules,
        severity=outcome.classification.severity,
    )
    log_to_firebase(
    ip=payload.client_ip,
    attack_type=outcome.predicted_class,
    threat_score=outcome.confidence,
    decision=result.get("decision", "unknown"),
    path=raw_request.path,
    method=payload.method,
    payload=payload.body,
)

    return ScanResponse(**result)


@router.get("/api/v1/stats", response_model=StatsResponse, tags=["observability"])
def get_stats() -> StatsResponse:
    db = get_database()
    return StatsResponse(**db.stats_summary())


@router.get("/api/v1/logs/export", tags=["observability"])
def export_logs_csv() -> StreamingResponse:
    db = get_database()
    rows = db.fetch_all_logs()

    buffer = io.StringIO()
    if rows:
        writer = csv.DictWriter(buffer, fieldnames=rows[0].keys())
        writer.writeheader()
        for row in rows:
            writer.writerow(dict(row))
    buffer.seek(0)

    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinel_logs.csv"},
    )


@router.post("/api/v1/logs/false-positive", tags=["observability"])
def mark_false_positive(payload: FalsePositiveRequest) -> dict:
    db = get_database()
    db.mark_false_positive(payload.log_id)
    return {"status": "updated", "log_id": payload.log_id}


@router.post("/api/v1/ip/whitelist", tags=["administration"])
def add_to_whitelist(payload: IPListRequest) -> dict:
    pipeline = get_pipeline()
    pipeline.ip_tracker.whitelist(payload.ip_address)
    db = get_database()
    db.insert_ip_list_event(
        payload.ip_address, "whitelist", payload.actor, datetime.now(timezone.utc).isoformat()
    )
    return {"status": "whitelisted", "ip_address": payload.ip_address}


@router.post("/api/v1/ip/blacklist", tags=["administration"])
def add_to_blacklist(payload: IPListRequest) -> dict:
    pipeline = get_pipeline()
    pipeline.ip_tracker.blacklist(payload.ip_address)
    db = get_database()
    db.insert_ip_list_event(
        payload.ip_address, "blacklist", payload.actor, datetime.now(timezone.utc).isoformat()
    )
    return {"status": "blacklisted", "ip_address": payload.ip_address}


@router.delete("/api/v1/ip/{ip_address}", tags=["administration"])
def remove_from_lists(ip_address: str) -> dict:
    pipeline = get_pipeline()
    pipeline.ip_tracker.remove_from_lists(ip_address)
    db = get_database()
    db.insert_ip_list_event(ip_address, "removed", "admin", datetime.now(timezone.utc).isoformat())
    return {"status": "removed", "ip_address": ip_address}


@router.get("/api/v1/ip/lists", tags=["administration"])
def get_ip_lists() -> dict:
    pipeline = get_pipeline()
    return pipeline.ip_tracker.snapshot()


@router.get("/api/v1/model/versions", response_model=List[ModelVersionInfo], tags=["model"])
def get_model_versions() -> List[ModelVersionInfo]:
    db = get_database()
    rows = db.fetch_model_versions()
    return [
        ModelVersionInfo(
            version_tag=row["version_tag"],
            trained_at=row["trained_at"],
            algorithm=row["algorithm"],
            n_train_samples=row["n_train_samples"],
            n_test_samples=row["n_test_samples"],
            notes=row["notes"],
        )
        for row in rows
    ]


@router.post("/api/v1/model/retrain", tags=["model"])
def trigger_retrain() -> dict:
    """Kicks off a synchronous retrain using the current dataset on disk.
    For a real production deployment this should be pushed to a background
    task queue; kept synchronous here for simplicity and transparency."""
    from ai_engine import trainer  # local import: keeps training deps out of hot path

    try:
        trainer.main()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db = get_database()
    db.insert_model_version(
        version_tag=f"manual-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
        trained_at=datetime.now(timezone.utc).isoformat(),
        algorithm="see feature_manifest.json",
        n_train=0,
        n_test=0,
        notes="Triggered via /api/v1/model/retrain",
    )
    return {"status": "retrained"}
@router.get("/api/v1/security/pqc/public-key", response_model=PQCPublicKeyResponse, tags=["security"])
def get_pqc_public_key() -> PQCPublicKeyResponse:
    manager = get_pqc_manager()
    return PQCPublicKeyResponse(public_key=manager.public_key_b64())


@router.post("/api/v1/security/pqc/rotate-key", tags=["security"])
def rotate_pqc_key() -> dict:
    manager = get_pqc_manager()
    manager.rotate_keypair()
    return {"status": "rotated", "new_public_key": manager.public_key_b64()}


@router.post("/api/v1/logs/export/secure", response_model=PQCEncryptedPayloadResponse, tags=["security"])
def export_logs_secure(payload: PQCSecureExportRequest) -> PQCEncryptedPayloadResponse:
    db = get_database()
    rows = db.fetch_all_logs()

    buffer = io.StringIO()
    if rows:
        writer = csv.DictWriter(buffer, fieldnames=rows[0].keys())
        writer.writeheader()
        for row in rows:
            writer.writerow(dict(row))
    plaintext = buffer.getvalue().encode("utf-8")

    manager = get_pqc_manager()
    if payload.external_public_key:
        encrypted = manager.encrypt_for_external_public_key(plaintext, payload.external_public_key)
    else:
        encrypted = manager.encrypt_for_server(plaintext)

    return PQCEncryptedPayloadResponse(**encrypted.to_dict())


@router.post("/api/v1/logs/export/secure/decrypt", tags=["security"])
def decrypt_secure_export(payload: PQCDecryptRequest) -> dict:
    manager = get_pqc_manager()
    encrypted = EncryptedPayload(
        kem_ciphertext_b64=payload.kem_ciphertext,
        nonce_b64=payload.nonce,
        ciphertext_b64=payload.ciphertext,
    )
    try:
        plaintext = manager.decrypt_with_server_key(encrypted)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Decryption failed: {exc}") from exc

    return {"decrypted_csv": plaintext.decode("utf-8", errors="replace")}
