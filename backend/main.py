import json
import secrets
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from .config import settings
from .database import Base, engine, get_db
from .models import Finding, ScanJob, Target
from .schemas import FindingOut, ScanCreate, StatusUpdate, TargetCreate
from .security import normalize_url, validate_public_url, verify_dns_txt
from .worker import run_scan


app = FastAPI(title="WebSec Guard")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if settings.cors_origins == "*" else [x.strip() for x in settings.cors_origins.split(",")],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup():
    Base.metadata.create_all(engine)


def require_api_key(x_api_key: str = Header(default=None)):
    if not secrets.compare_digest(x_api_key or "", settings.api_key):
        raise HTTPException(status_code=401, detail="Invalid API key")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/v1/targets")
def create_target(payload: TargetCreate, db: Session = Depends(get_db), _=Depends(require_api_key)):
    try:
        url = validate_public_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    existing = db.query(Target).filter(Target.url == url).first()
    if existing:
        return existing
    domain = urlparse(url).hostname
    target = Target(url=url, domain=domain, verify_token=secrets.token_urlsafe(24))
    db.add(target)
    db.commit()
    db.refresh(target)
    return target


@app.get("/api/v1/targets")
def list_targets(db: Session = Depends(get_db), _=Depends(require_api_key)):
    targets = db.query(Target).all()
    result = []
    for target in targets:
        job = db.query(ScanJob).filter(ScanJob.target_id == target.id).order_by(ScanJob.started_at.desc()).first()
        result.append({
            "id": target.id, "url": target.url, "domain": target.domain,
            "is_verified": target.is_verified, "verify_token": target.verify_token,
            "created_at": target.created_at,
            "latest_score": job.score if job else None,
            "latest_compromise_risk": job.compromise_risk if job else None,
        })
    return result


@app.post("/api/v1/targets/{target_id}/verify")
def verify_target(target_id: int, db: Session = Depends(get_db), _=Depends(require_api_key)):
    target = db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    target.is_verified = verify_dns_txt(target.domain, target.verify_token)
    db.commit()
    return {"is_verified": target.is_verified}


@app.post("/api/v1/scans")
def create_scan(payload: ScanCreate, db: Session = Depends(get_db), _=Depends(require_api_key)):
    try:
        url = validate_public_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    target = db.query(Target).filter(Target.url == url).first()
    if not target:
        target = Target(url=url, domain=urlparse(url).hostname, verify_token=secrets.token_urlsafe(24))
        db.add(target)
        db.commit()
        db.refresh(target)
    if payload.profile == "risk" and not target.is_verified:
        raise HTTPException(status_code=403, detail="Risk profile requires DNS ownership verification")
    job = ScanJob(target_id=target.id, profile=payload.profile)
    db.add(job)
    db.commit()
    db.refresh(job)
    run_scan(job.id)
    return job


@app.get("/api/v1/scans/{job_id}")
def get_scan(job_id: str, db: Session = Depends(get_db), _=Depends(require_api_key)):
    job = db.get(ScanJob, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    fingerprints = {row.fingerprint for row in job.findings}
    previous = (db.query(Finding).filter(Finding.target_id == job.target_id, Finding.job_id != job_id)
                .order_by(Finding.last_seen_at.desc()).all())
    previous_fingerprints = {row.fingerprint for row in previous}
    return {
        "id": job.id, "target_id": job.target_id, "profile": job.profile, "status": job.status,
        "score": job.score, "grade": job.grade, "compromise_risk": job.compromise_risk,
        "summary_json": job.summary_json, "error_message": job.error_message,
        "started_at": job.started_at, "finished_at": job.finished_at,
        "findings": job.findings,
        "diff": {"added": sorted(fingerprints - previous_fingerprints),
                 "resolved": sorted(previous_fingerprints - fingerprints)},
    }


@app.patch("/api/v1/findings/{finding_id}/status")
def update_finding_status(finding_id: int, payload: StatusUpdate,
                          db: Session = Depends(get_db), _=Depends(require_api_key)):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    finding.status = payload.status
    finding.last_seen_at = datetime.now(timezone.utc)
    db.commit()
    return finding
