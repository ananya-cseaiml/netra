"""Pydantic v2 request and response schemas for NETRA API."""
from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class MonitorStartRequest(BaseModel):
    interface_name: str = Field(..., min_length=1, max_length=64)
    duration_limit_sec: int = Field(default=300, ge=10, le=86400)
    mode: str = Field(default="offline_snapshot", pattern="^(live_scapy|live_counters|offline_snapshot)$")


class LiveStartRequest(BaseModel):
    interface_name: str = Field(..., min_length=1, max_length=128)
    mode: str = Field(default="live_scapy", pattern="^(live_scapy|live_counters)$")
    duration_limit_sec: int = Field(default=300, ge=10, le=86400)


class ClassifyFlowRequest(BaseModel):
    flow_duration: float = Field(..., gt=0)
    fwd_packets: int = Field(..., ge=1)
    bwd_packets: int = Field(..., ge=0)
    total_bytes: float = Field(..., gt=0)
    avg_packet_size: float = Field(..., gt=0)
    bytes_per_sec: float = Field(..., gt=0)
    packets_per_sec: float = Field(..., gt=0)
    protocol: str = Field(default="TLS", max_length=16)
    iat_mean: float = Field(..., ge=0)


class SensitivityUpdateRequest(BaseModel):
    threshold: float = Field(..., ge=0.35, le=0.85)


class SettingsUpdateRequest(BaseModel):
    interface_name: Optional[str] = Field(default=None, max_length=64)
    monitoring_duration_sec: Optional[int] = Field(default=None, ge=10, le=86400)
    anomaly_sensitivity: Optional[float] = Field(default=None, ge=0.35, le=0.85)
    congestion_moderate_pct: Optional[float] = Field(default=None, ge=10, le=95)
    congestion_high_pct: Optional[float] = Field(default=None, ge=20, le=98)
    congestion_critical_pct: Optional[float] = Field(default=None, ge=30, le=99)
    link_capacity_mbps: Optional[float] = Field(default=None, ge=1, le=100000)
    export_format: Optional[str] = Field(default=None, pattern="^(csv|json)$")
    include_synthetic_label: Optional[bool] = Field(default=None)


class TrainModelsRequest(BaseModel):
    dataset_id: Optional[str] = Field(default=None, max_length=64)


class HealthResponse(BaseModel):
    status: str
    engine: str
    models_ready: Dict[str, str]
