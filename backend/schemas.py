from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


Severity = Literal["critical", "high", "medium", "low", "info"]


class FindingSchema(BaseModel):
    fingerprint: str
    tool: str
    rule_id: str
    severity: Severity
    possible_host_compromise: bool = False
    title: str
    location: str
    evidence: str = ""
    remediation: str = ""


class FindingOut(FindingSchema):
    id: int
    status: str
    first_seen_at: datetime
    last_seen_at: datetime


class TargetCreate(BaseModel):
    url: str


class TargetOut(BaseModel):
    id: int
    url: str
    domain: str
    is_verified: bool
    verify_token: str
    created_at: datetime


class ScanCreate(BaseModel):
    url: str
    profile: Literal["quick", "full", "risk"] = "quick"


class ScanOut(BaseModel):
    id: str
    target_id: int
    profile: str
    status: str
    score: int | None = None
    grade: str | None = None
    compromise_risk: str | None = None
    summary_json: str
    error_message: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None


class StatusUpdate(BaseModel):
    status: Literal["ignored", "open"]
