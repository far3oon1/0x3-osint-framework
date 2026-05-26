"""Pydantic models for API requests and responses."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class OSINTRequest(BaseModel):
    target: str = Field(..., description="Target to investigate")
    kwargs: dict[str, Any] = Field(default_factory=dict, description="Additional parameters")


class BatchTask(BaseModel):
    module: str = Field(..., description="Module name (e.g. domain_whois)")
    target: str = Field(..., description="Target to investigate")
    kwargs: dict[str, Any] = Field(default_factory=dict)


class OSINTResponse(BaseModel):
    module: str
    target: str
    status: str
    data: dict[str, Any]
    errors: list[str]
    execution_time: float
    timestamp: str


class BatchRequest(BaseModel):
    tasks: list[BatchTask]


class DomainRequest(OSINTRequest):
    pass


class EmailRequest(OSINTRequest):
    verify_smtp: bool = True


class UsernameRequest(OSINTRequest):
    platforms: list[str] | None = None


class HealthResponse(BaseModel):
    status: str
    version: str
    timestamp: str


class ModuleListResponse(BaseModel):
    modules: dict[str, str]
    total: int


class ErrorResponse(BaseModel):
    detail: str
    type: str | None = None
