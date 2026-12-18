import asyncio
import json
import secrets
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
from huey import SqliteHuey

from .config import settings
from .database import Base, SessionLocal, engine
from .models import Finding, ScanJob, Target
from .scanners.asset_audit import AssetAudit
from .scanners.config_exposure import ConfigExposure
from .scanners.dns_audit import DNSAudit
from .scanners.header_audit import HeaderAudit
from .scanners.service_exposure import ServiceExposure
from .scanners.tls_audit import TLSAudit


huey = SqliteHuey("websec", filename=settings.huey_db_path)
Base.metadata.create_all(engine)


def score_findings(findings):
    penalties = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
    score = max(0, 100 - sum(penalties.get(f["severity"], 0) for f in findings))
    if score >= 90:
        grade = "A+"
    elif score >= 80:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    summary = {level: sum(f["severity"] == level for f in findings)
               for level in ("critical", "high", "medium", "low", "info")}
    return score, grade, summary


def compromise_risk(findings):
    if any(f["rule_id"].startswith(("EXPOSED_", "CISA_")) or f["severity"] == "critical" and f["possible_host_compromise"]
           for f in findings):
        return "critical"
    if any(f["severity"] == "high" and f["possible_host_compromise"] for f in findings):
        return "high"
    if findings:
        return "medium"
    return "low"


async def notify_telegram(message):
    if not settings.telegram_bot_token or not settings.telegram_chat_id:
        return
    url = f"https://api.telegram.org/bot{settings.telegram_bot_token}/sendMessage"
    async with httpx.AsyncClient(timeout=10.0) as client:
        await client.post(url, json={"chat_id": settings.telegram_chat_id, "text": message})


@huey.task()
def run_scan(job_id: str):
    db = SessionLocal()
    try:
        job = db.get(ScanJob, job_id)
        if not job:
            return
        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        db.commit()
        target = db.get(Target, job.target_id)
        parsed = urlparse(target.url)
        domain = parsed.hostname

        async def execute():
            findings = []
            findings += await HeaderAudit().scan(target.url, domain)
            findings += await TLSAudit().scan(target.url, domain)
            findings += await DNSAudit().scan(target.url, domain)
            if job.profile in ("full", "risk"):
                findings += await AssetAudit().scan(target.url, domain)
            if job.profile == "risk":
                findings += await ServiceExposure().scan(target.url, domain)
                findings += await ConfigExposure().scan(target.url, domain)
            return findings

        findings = asyncio.run(execute())
        previous = (db.query(Finding).filter(Finding.target_id == target.id)
                    .order_by(Finding.last_seen_at.desc()).all())
        previous_by_fingerprint = {}
        for item in previous:
            previous_by_fingerprint.setdefault(item.fingerprint, item)

        now = datetime.now(timezone.utc)
        current_fingerprints = set()
        for finding in findings:
            fingerprint = finding["fingerprint"]
            current_fingerprints.add(fingerprint)
            prior = previous_by_fingerprint.get(fingerprint)
            status = "ignored" if prior and prior.status == "ignored" else "open"
            db.add(Finding(
                job_id=job.id, target_id=target.id, fingerprint=fingerprint,
                tool=finding["tool"], rule_id=finding["rule_id"],
                severity=finding["severity"],
                possible_host_compromise=finding["possible_host_compromise"],
                title=finding["title"], location=finding["location"],
                evidence=finding["evidence"], remediation=finding["remediation"],
                status=status, first_seen_at=now, last_seen_at=now,
            ))
        for fingerprint, prior in previous_by_fingerprint.items():
            if fingerprint not in current_fingerprints and prior.status == "open":
                prior.status = "resolved"

        score, grade, summary = score_findings(findings)
        job.score = score
        job.grade = grade
        job.compromise_risk = compromise_risk(findings)
        job.summary_json = json.dumps(summary)
        job.status = "completed"
        job.finished_at = now
        db.commit()

        new_critical = [f for f in findings if f["severity"] in ("critical", "high")
                        and f["fingerprint"] not in previous_by_fingerprint]
        if new_critical:
            asyncio.run(notify_telegram(
                f"WebSec Guard: {len(new_critical)} new high/critical findings for {target.url}"
            ))
    except Exception as exc:
        if "job" in locals():
            job.status = "failed"
            job.error_message = str(exc)[:2000]
            job.finished_at = datetime.now(timezone.utc)
            db.commit()
    finally:
        db.close()
