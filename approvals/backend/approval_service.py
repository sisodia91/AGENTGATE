
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

from sqlalchemy.orm import Session

from .models import ApprovalRequest, ApprovalResult, EvidencePack
from .schemas import ApprovalCreate, DecisionInput


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def make_aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def expire_request(req: ApprovalRequest, db: Session) -> bool:
    """Claim an expired request once, even if a reviewer or worker races us."""
    now = utc_now()
    if req.status != "pending" or make_aware(req.expires_at) > now:
        return False
    changed = (db.query(ApprovalRequest)
               .filter_by(id=req.id, status="pending")
               .filter(ApprovalRequest.expires_at <= now)
               .update({"status": "denied"}, synchronize_session=False))
    if not changed:
        db.refresh(req)
        return False
    db.add(ApprovalResult(
        request_id=req.id, decision="denied", reviewer="SYSTEM",
        comments="Request timed out and was automatically denied by policy.",
        decided_at=now,
    ))
    db.commit()
    return True


def expire_pending_requests(db: Session) -> int:
    expired = (db.query(ApprovalRequest)
               .filter(ApprovalRequest.status == "pending",
                       ApprovalRequest.expires_at <= utc_now()).all())
    return sum(expire_request(req, db) for req in expired)


def create_request(
    data: ApprovalCreate,
    db: Session
) -> ApprovalRequest:

    created = utc_now()
    expires = created + timedelta(minutes=data.timeout_minutes)

    req = ApprovalRequest(
        title=data.title,
        description=data.description,
        requested_by=data.requested_by,
        action_type=data.action_type,
        risk_level=data.risk_level.lower(),
        status="pending",
        created_at=created,
        expires_at=expires,
    )

    db.add(req)
    db.flush()

    evidence = EvidencePack(
        request_id=req.id,
        summary=data.evidence.summary,
        source=data.evidence.source,
        risk_reason=data.evidence.risk_reason,
        affected_resources=data.evidence.affected_resources,
        supporting_data=data.evidence.supporting_data
    )

    db.add(evidence)
    db.commit()
    db.refresh(req)

    return req


def get_all_requests(
    db: Session,
    status_filter: Optional[str] = None
) -> List[ApprovalRequest]:

    expire_pending_requests(db)

    query = db.query(ApprovalRequest)

    if status_filter:
        query = query.filter(
            ApprovalRequest.status == status_filter.lower()
        )

    return query.order_by(
        ApprovalRequest.created_at.desc()
    ).all()


def get_request_details(
    request_id: str,
    db: Session
) -> Optional[dict]:

    req = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.id == request_id)
        .first()
    )

    if not req:
        return None

    expire_request(req, db)
    db.refresh(req)

    evidence = (
        db.query(EvidencePack)
        .filter(EvidencePack.request_id == request_id)
        .all()
    )

    result = (
        db.query(ApprovalResult)
        .filter(ApprovalResult.request_id == request_id)
        .first()
    )

    return {
        "request": req,
        "evidence": evidence,
        "result": result
    }


def decide_request(
    request_id: str,
    data: DecisionInput,
    db: Session
) -> Tuple[Optional[ApprovalResult], Optional[str]]:

    req = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.id == request_id)
        .first()
    )

    if not req:
        return None, "Approval request not found."

    if expire_request(req, db):
        return None, (
            "Request deadline expired. "
            "Status was automatically set to 'denied'."
        )

    if req.status != "pending":
        return None, (
            f"Request is already finalized as '{req.status}'."
        )

    norm_decision = data.decision.lower()

    decided_at = utc_now()
    changed = (db.query(ApprovalRequest)
               .filter_by(id=req.id, status="pending")
               .filter(ApprovalRequest.expires_at > decided_at)
               .update({"status": norm_decision}, synchronize_session=False))
    if not changed:
        db.refresh(req)
        expire_request(req, db)
        return None, "Request is already finalized or expired."

    result = ApprovalResult(
        request_id=req.id,
        decision=norm_decision,
        reviewer=data.reviewer,
        comments=data.comments,
        decided_at=decided_at
    )

    db.add(result)
    db.commit()
    db.refresh(result)

    return result, None


def get_activity_events(db: Session) -> list:
    """
    Build an activity timeline from approval requests
    and their recorded decisions.
    """

    events = []

    # First: request creation events
    requests = db.query(ApprovalRequest).all()

    for req in requests:
        events.append({
            "request_id": req.id,
            "title": req.title,
            "event_type": "created",
            "description": "Approval request created.",
            "actor": req.requested_by,
            "timestamp": req.created_at
        })

    # Second: approval and denial events
    results = db.query(ApprovalResult).all()

    for result in results:
        req = result.request

        if req is None:
            continue

        if result.decision == "approved":
            description = "Approval request approved."

        elif result.reviewer == "SYSTEM":
            description = (
                "Request automatically denied because its deadline expired."
            )

        else:
            description = "Approval request denied."

        if result.comments:
            description += f" Comments: {result.comments}"

        events.append({
            "request_id": result.request_id,
            "title": req.title,
            "event_type": result.decision,
            "description": description,
            "actor": result.reviewer,
            "timestamp": result.decided_at
        })

    # Newest events first
    events.sort(
        key=lambda event: make_aware(event["timestamp"]),
        reverse=True
    )

    return events
