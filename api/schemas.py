"""
api/schemas.py

Pydantic request/response contracts for the public API surface.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    """Allows a caller to submit an arbitrary request for manual scanning,
    independent of the live middleware (used by the replay simulator / tests)."""

    method: str = Field(default="GET")
    url: str = Field(..., description="Full path + query string, e.g. /search?q=' OR 1=1--")
    headers: Dict[str, str] = Field(default_factory=dict)
    cookies: Dict[str, str] = Field(default_factory=dict)
    body: str = Field(default="")
    client_ip: str = Field(default="127.0.0.1")


class ScanResponse(BaseModel):
    predicted_class: str
    confidence: float
    class_probabilities: Dict[str, float]
    heuristic_score: float
    triggered_rules: List[str]
    anomaly_score: float
    behaviour_score: float
    ip_reputation_score: float
    threat_score: float
    decision: str
    severity: str
    attack_description: str


class StatsResponse(BaseModel):
    total_requests: int
    by_decision: Dict[str, int]
    by_class: Dict[str, int]
    top_attacked_endpoints: List[Dict[str, object]]


class IPListRequest(BaseModel):
    ip_address: str
    actor: str = Field(default="admin")


class FalsePositiveRequest(BaseModel):
    log_id: int


class ModelVersionInfo(BaseModel):
    version_tag: str
    trained_at: str
    algorithm: str
    n_train_samples: Optional[int] = None
    n_test_samples: Optional[int] = None
    notes: Optional[str] = None


class PQCPublicKeyResponse(BaseModel):
    algorithm: str = Field(default="ML-KEM-768 (CRYSTALS-Kyber)")
    public_key: str


class PQCSecureExportRequest(BaseModel):
    external_public_key: Optional[str] = None


class PQCEncryptedPayloadResponse(BaseModel):
    kem_ciphertext: str
    nonce: str
    ciphertext: str
    algorithm: str


class PQCDecryptRequest(BaseModel):
    kem_ciphertext: str
    nonce: str
    ciphertext: str