"""SQLAlchemy models for the data model in ``docs/SPEC.md``."""

import enum
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScopeKind(str, enum.Enum):
    allow = "allow"
    deny = "deny"


class AssetKind(str, enum.Enum):
    domain = "domain"
    host = "host"
    url = "url"
    service = "service"


class ScanStatus(str, enum.Enum):
    pending = "pending"
    running = "running"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class Severity(str, enum.Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class FindingStatus(str, enum.Enum):
    new = "new"
    confirmed = "confirmed"
    false_positive = "false_positive"
    accepted = "accepted"
    fixed = "fixed"
    reopened = "reopened"


def _enum(cls: type[enum.Enum]) -> Enum:
    """Portable enum column: VARCHAR + CHECK, works on SQLite and PostgreSQL."""
    return Enum(cls, native_enum=False, length=max(len(m.name) for m in cls))


class Scope(Base):
    """Allowed and denied targets. Entries are unique per (kind, value)."""

    __tablename__ = "scopes"
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_scopes_kind_value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[ScopeKind] = mapped_column(_enum(ScopeKind))
    value: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_assets_kind_value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[AssetKind] = mapped_column(_enum(AssetKind))
    value: Mapped[str] = mapped_column(String(1024))
    technologies: Mapped[list] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    findings: Mapped[list["Finding"]] = relationship(back_populates="asset")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tool: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(1024))
    status: Mapped[ScanStatus] = mapped_column(_enum(ScanStatus), default=ScanStatus.pending)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    raw_output_path: Mapped[str | None] = mapped_column(String(2048))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL")
    )
    title: Mapped[str] = mapped_column(String(512))
    severity: Mapped[Severity] = mapped_column(_enum(Severity), default=Severity.info)
    cve: Mapped[str | None] = mapped_column(String(32))
    epss: Mapped[float | None] = mapped_column(Float)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    location: Mapped[str | None] = mapped_column(String(2048))
    reproduction: Mapped[str | None] = mapped_column(Text)
    impact: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    status: Mapped[FindingStatus] = mapped_column(_enum(FindingStatus), default=FindingStatus.new)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    asset: Mapped["Asset | None"] = relationship(back_populates="findings")
    history: Mapped[list["FindingHistory"]] = relationship(
        back_populates="finding",
        cascade="all, delete-orphan",
        order_by="FindingHistory.created_at",
    )


class FindingHistory(Base):
    __tablename__ = "finding_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )
    old_status: Mapped[FindingStatus | None] = mapped_column(_enum(FindingStatus))
    new_status: Mapped[FindingStatus] = mapped_column(_enum(FindingStatus))
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    finding: Mapped["Finding"] = relationship(back_populates="history")


class AuditLog(Base):
    """Append-only record of actions; every mutating endpoint writes one."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    actor: Mapped[str] = mapped_column(String(64))
    target: Mapped[str | None] = mapped_column(String(1024))
    detail: Mapped[dict | None] = mapped_column(JSON)
    ip: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class Job(Base):
    """A queued or running tool invocation. Target is always scope-checked."""

    __tablename__ = "jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tool: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(1024))
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[ScanStatus] = mapped_column(_enum(ScanStatus), default=ScanStatus.pending)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=300)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    raw_output_path: Mapped[str | None] = mapped_column(String(2048))
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    logs: Mapped[list["JobLog"]] = relationship(
        back_populates="job", cascade="all, delete-orphan", order_by="JobLog.id"
    )


class JobLog(Base):
    __tablename__ = "job_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), index=True)
    stream: Mapped[str] = mapped_column(String(16), default="stdout")
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    job: Mapped["Job"] = relationship(back_populates="logs")

class Schedule(Base):
    """A seed run through the recon pipeline on an interval."""

    __tablename__ = "schedules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    seed: Mapped[str] = mapped_column(String(1024))
    interval_seconds: Mapped[int] = mapped_column(Integer, default=86400)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class Secret(Base):
    """A discovered secret: only a SHA-256 fingerprint and a masked preview."""

    __tablename__ = "secrets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    service: Mapped[str] = mapped_column(String(128))
    preview: Mapped[str] = mapped_column(String(64))
    location: Mapped[str | None] = mapped_column(String(2048))
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL")
    )
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class Cve(Base):
    """A CVE enriched from NVD, CISA KEV and EPSS."""

    __tablename__ = "cves"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text)
    cvss_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[Severity | None] = mapped_column(_enum(Severity))
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_due_date: Mapped[str | None] = mapped_column(String(32))
    epss: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    references: Mapped[list | None] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

class Alert(Base):
    """A normalized alert from an external SOC source (Wazuh/Suricata)."""

    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("source", "external_id", name="uq_alerts_source_external"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(String(32), index=True)
    external_id: Mapped[str] = mapped_column(String(128))
    rule_id: Mapped[str | None] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(512))
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(_enum(Severity), default=Severity.info)
    host: Mapped[str | None] = mapped_column(String(255))
    source_ip: Mapped[str | None] = mapped_column(String(64))
    dest_ip: Mapped[str | None] = mapped_column(String(64))
    mitre: Mapped[list | None] = mapped_column(JSON)
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL")
    )
    event_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    vlan_id: Mapped[int | None] = mapped_column(Integer)
    mac_address: Mapped[str | None] = mapped_column(String(32))
    mac_vendor: Mapped[str | None] = mapped_column(String(128))
    device_hostname: Mapped[str | None] = mapped_column(String(255))
    device_ip: Mapped[str | None] = mapped_column(String(64))
    subnet_known: Mapped[bool | None] = mapped_column(Boolean)
    classification: Mapped[str | None] = mapped_column(String(64))
    enrichment: Mapped[dict | None] = mapped_column(JSON)
    investigation: Mapped[dict | None] = mapped_column(JSON)
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False, index=True)

    asset: Mapped["Asset | None"] = relationship()

class DetectionTest(Base):
    """A safe detection test mapped to a MITRE ATT&CK technique."""

    __tablename__ = "detection_tests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    technique_id: Mapped[str] = mapped_column(String(32), index=True)
    description: Mapped[str | None] = mapped_column(Text)
    safe: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    runs: Mapped[list["DetectionRun"]] = relationship(
        back_populates="test", cascade="all, delete-orphan", order_by="DetectionRun.id"
    )


class DetectionRun(Base):
    __tablename__ = "detection_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    test_id: Mapped[int] = mapped_column(
        ForeignKey("detection_tests.id", ondelete="CASCADE"), index=True
    )
    approved_by: Mapped[str] = mapped_column(String(64))
    detected: Mapped[bool] = mapped_column(Boolean, default=False)
    alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("alerts.id", ondelete="SET NULL")
    )
    notes: Mapped[str | None] = mapped_column(Text)
    ran_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    test: Mapped["DetectionTest"] = relationship(back_populates="runs")

class FindingDraft(Base):
    """Agent-produced draft for a finding; a human must accept it."""

    __tablename__ = "finding_drafts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )
    impact: Mapped[str | None] = mapped_column(Text)
    reproduction: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    model: Mapped[str | None] = mapped_column(String(128))
    accepted: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class VerificationRun(Base):
    __tablename__ = "verification_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str] = mapped_column(String(32), default="proposed")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    steps: Mapped[list["VerificationStep"]] = relationship(
        back_populates="run", cascade="all, delete-orphan", order_by="VerificationStep.id"
    )


class VerificationStep(Base):
    __tablename__ = "verification_steps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(
        ForeignKey("verification_runs.id", ondelete="CASCADE"), index=True
    )
    tool: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(1024))
    approved: Mapped[bool] = mapped_column(Boolean, default=False)
    executed: Mapped[bool] = mapped_column(Boolean, default=False)
    result: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    run: Mapped["VerificationRun"] = relationship(back_populates="steps")

class Remediation(Base):
    """A remediation patch opened as a pull request; never merged automatically."""

    __tablename__ = "remediations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )
    branch: Mapped[str] = mapped_column(String(255))
    pr_url: Mapped[str | None] = mapped_column(String(2048))
    patch: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(32), default="pr_open")
    retest_result: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

class PasswordAudit(Base):
    """A password-audit run. Cracked results are stored encrypted only."""

    __tablename__ = "password_audits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target: Mapped[str] = mapped_column(String(1024))
    status: Mapped[str] = mapped_column(String(32), default="completed")
    approved_by: Mapped[str] = mapped_column(String(64))
    encrypted_results: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class WifiObservation(Base):
    """A Wi-Fi observation imported from an external sensor for an owned SSID."""

    __tablename__ = "wifi_observations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ssid: Mapped[str] = mapped_column(String(255), index=True)
    bssid: Mapped[str | None] = mapped_column(String(64))
    encryption: Mapped[str | None] = mapped_column(String(64))
    channel: Mapped[int | None] = mapped_column(Integer)
    signal: Mapped[int | None] = mapped_column(Integer)
    hidden: Mapped[bool] = mapped_column(Boolean, default=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PlanStatus(str, enum.Enum):
    planning = "planning"
    awaiting_approval = "awaiting_approval"
    completed = "completed"
    failed = "failed"
    stopped = "stopped"


class PlanRun(Base):
    """A bounded, human-approved recon/scan plan proposed by an agent."""

    __tablename__ = "plan_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target: Mapped[str] = mapped_column(String(1024))
    goal: Mapped[str | None] = mapped_column(Text)
    status: Mapped[PlanStatus] = mapped_column(_enum(PlanStatus), default=PlanStatus.planning)
    max_steps: Mapped[int] = mapped_column(Integer, default=6)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    steps: Mapped[list["PlanStep"]] = relationship(
        back_populates="run",
        cascade="all, delete-orphan",
        order_by="PlanStep.position",
    )


class PlanStep(Base):
    """One proposed step in a plan. It runs only once a human approves it."""

    __tablename__ = "plan_steps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(
        ForeignKey("plan_runs.id", ondelete="CASCADE"), index=True
    )
    position: Mapped[int] = mapped_column(Integer, default=0)
    tool: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(1024))
    rationale: Mapped[str | None] = mapped_column(Text)
    approved: Mapped[bool] = mapped_column(Boolean, default=False)
    executed: Mapped[bool] = mapped_column(Boolean, default=False)
    observation: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    run: Mapped["PlanRun"] = relationship(back_populates="steps")


class Role(str, enum.Enum):
    viewer = "viewer"
    operator = "operator"
    admin = "admin"


class User(Base):
    """A local or OIDC-backed account with a role (viewer/operator/admin)."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str | None] = mapped_column(Text)
    role: Mapped[Role] = mapped_column(_enum(Role), default=Role.viewer)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    provider: Mapped[str] = mapped_column(String(16), default="local")
    subject: Mapped[str | None] = mapped_column(String(255), index=True)
    email: Mapped[str | None] = mapped_column(String(255))
    display_name: Mapped[str | None] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    totp_secret: Mapped[str | None] = mapped_column(String(64))  # base32 TOTP secret; None = 2FA disabled
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)


class SavedView(Base):
    """A named filter preset for a list page (findings, alerts, audit)."""

    __tablename__ = "saved_views"
    __table_args__ = (
        UniqueConstraint("page", "name", name="uq_saved_views_page_name"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    page: Mapped[str] = mapped_column(String(32), index=True)
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ReportSchedule(Base):
    """A recurring report delivery (markdown or PDF) over email."""

    __tablename__ = "report_schedules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), default="Findings report")
    format: Mapped[str] = mapped_column(String(16), default="markdown")
    recipients: Mapped[list] = mapped_column(JSON, default=list)
    interval_seconds: Mapped[int] = mapped_column(Integer, default=86400)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


COMPLIANCE_REGULATIONS = ("nis2", "ksc", "gdpr", "dora")
COMPLIANCE_STATUSES = ("draft", "submitted", "closed")


class ComplianceReport(Base):
    """A structured incident notification report (NIS2/KSC/GDPR/DORA).

    Lifecycle: draft → submitted → closed.
    Deadlines are computed from incident_at on creation and cached in deadlines JSON.
    """

    __tablename__ = "compliance_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    regulation: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(16), default="draft", index=True)
    severity: Mapped[str | None] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    affected_systems: Mapped[str | None] = mapped_column(Text)
    root_cause: Mapped[str | None] = mapped_column(Text)
    impact: Mapped[str | None] = mapped_column(Text)
    containment_actions: Mapped[str | None] = mapped_column(Text)
    lessons_learned: Mapped[str | None] = mapped_column(Text)
    incident_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str | None] = mapped_column(String(128))
    submitted_by: Mapped[str | None] = mapped_column(String(128))
    deadlines: Mapped[dict | None] = mapped_column(JSON)
    alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("alerts.id", ondelete="SET NULL"), index=True
    )


class ReportRun(Base):
    """One delivery attempt of a scheduled report."""

    __tablename__ = "report_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    schedule_id: Mapped[int | None] = mapped_column(
        ForeignKey("report_schedules.id", ondelete="SET NULL"), index=True
    )
    format: Mapped[str] = mapped_column(String(16))
    recipients: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(16), default="sent")
    error: Mapped[str | None] = mapped_column(Text)
    sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class YaraRule(Base):
    """A stored YARA rule for scanning alert text and uploaded files."""

    __tablename__ = "yara_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    description: Mapped[str | None] = mapped_column(Text)
    tags: Mapped[list] = mapped_column(JSON, default=list)
class AlertException(Base):
    """Alert suppression exception: matching alerts are suppressed (not deleted).

    Matching criteria: rule_id, field, value (exact, wildcard, or CIDR).
    suppressed_count tracks how many alerts have been hidden.
    """

    __tablename__ = "alert_exceptions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Optional rule/source filter (None = match any rule)
    rule_id: Mapped[str | None] = mapped_column(String(128), index=True)
    # Alert field to match against (source_ip, host, title, source, …)
    field: Mapped[str] = mapped_column(String(64), nullable=False)
    # Value to match: exact string, glob (* wildcard), or CIDR for IP fields
    value: Mapped[str] = mapped_column(String(256), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    suppressed_count: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
class BackupJob(Base):
    """A configured backup staleness check job."""

    __tablename__ = "backup_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(256))
    probe_type: Mapped[str] = mapped_column(String(16))
    target: Mapped[str] = mapped_column(Text)
    max_age_hours: Mapped[float] = mapped_column(Float, default=25.0)


class BackupResult(Base):
    """A single backup staleness check result."""

    __tablename__ = "backup_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int] = mapped_column(Integer, index=True)
    name: Mapped[str] = mapped_column(String(256))
    probe_type: Mapped[str] = mapped_column(String(16))
    last_backup_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    age_hours: Mapped[float | None] = mapped_column(Float)
    stale: Mapped[bool] = mapped_column(Boolean)
class TlsEndpoint(Base):
    """A TLS endpoint to monitor for cert expiry."""

    __tablename__ = "tls_endpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host: Mapped[str] = mapped_column(String(256), index=True)
    port: Mapped[int] = mapped_column(Integer, default=443)
    label: Mapped[str | None] = mapped_column(String(256))
    last_days_remaining: Mapped[int | None] = mapped_column(Integer)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class TlsCheckResult(Base):
    """A single TLS certificate check result."""

    __tablename__ = "tls_check_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    endpoint_id: Mapped[int] = mapped_column(Integer, index=True)
    host: Mapped[str] = mapped_column(String(256))
    port: Mapped[int] = mapped_column(Integer)
    subject_cn: Mapped[str | None] = mapped_column(String(512))
    issuer: Mapped[str | None] = mapped_column(String(512))
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    days_remaining: Mapped[int | None] = mapped_column(Integer)
    expired: Mapped[bool] = mapped_column(Boolean, default=False)
    san: Mapped[list] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
class ChangeWindow(Base):
    """A recurring maintenance/change window during which scans and actuators are allowed."""

    __tablename__ = "change_windows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(256))
    cron: Mapped[str] = mapped_column(String(64))
    duration_minutes: Mapped[int] = mapped_column(Integer, default=60)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
class ContainerScan(Base):
    """A Trivy container scan job."""

    __tablename__ = "container_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    image: Mapped[str] = mapped_column(String(512), index=True)
    status: Mapped[str] = mapped_column(String(32), default="running")
    vuln_count: Mapped[int | None] = mapped_column(Integer)
    critical_count: Mapped[int | None] = mapped_column(Integer)
    high_count: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ContainerVuln(Base):
    """A single vulnerability from a Trivy container scan."""

    __tablename__ = "container_vulns"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(Integer, index=True)
    vuln_id: Mapped[str] = mapped_column(String(64))
    pkg_name: Mapped[str] = mapped_column(String(256))
    installed_version: Mapped[str] = mapped_column(String(128))
    fixed_version: Mapped[str | None] = mapped_column(String(128))
    severity: Mapped[str] = mapped_column(String(32))
    title: Mapped[str | None] = mapped_column(Text)
    cvss_score: Mapped[float | None] = mapped_column(Float)
class KnownDevice(Base):
    """A network device known by MAC address."""

    __tablename__ = "known_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mac: Mapped[str] = mapped_column(String(17), unique=True, index=True)
    last_ip: Mapped[str | None] = mapped_column(String(45))
    label: Mapped[str] = mapped_column(String(256), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DeviceEvent(Base):
    """A device sighting event (MAC seen at IP)."""

    __tablename__ = "device_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mac: Mapped[str] = mapped_column(String(17), index=True)
    ip: Mapped[str] = mapped_column(String(45))
    iface: Mapped[str] = mapped_column(String(32))
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
class DockerSnapshot(Base):
    """A point-in-time snapshot of a Docker container's state."""

    __tablename__ = "docker_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    container_id: Mapped[str] = mapped_column(String(12), index=True)
    name: Mapped[str] = mapped_column(String(256))
    image: Mapped[str] = mapped_column(String(512))
    state: Mapped[str] = mapped_column(String(32))
    health: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(256))
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
class ICTSupplier(Base):
    """ICT/third-party supplier for NIS2 supply-chain risk register."""

    __tablename__ = "ict_suppliers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(256), unique=True, nullable=False)
    category: Mapped[str | None] = mapped_column(String(64))  # e.g. cloud, saas, integrator
    tier: Mapped[str] = mapped_column(String(16), default="medium")  # critical/high/medium/low
    contract_ref: Mapped[str | None] = mapped_column(String(128))
    contact_email: Mapped[str | None] = mapped_column(String(255))
    notes: Mapped[str | None] = mapped_column(Text)
    last_reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_review_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
class NetflowRecord(Base):
    """A single normalised flow record (NetFlow v5/v9 or IPFIX)."""

    __tablename__ = "netflow_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    src_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    dst_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    src_port: Mapped[int | None] = mapped_column(Integer)
    dst_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str | None] = mapped_column(String(16))
    bytes: Mapped[int] = mapped_column(Integer, default=0)
    packets: Mapped[int] = mapped_column(Integer, default=0)
    start_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    end_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    flags: Mapped[int | None] = mapped_column(Integer)
    tos: Mapped[int | None] = mapped_column(Integer)
class NotificationChannel(Base):
    """A configured notification destination (Slack/Teams/email/PagerDuty)."""

    __tablename__ = "notification_channels"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    channel: Mapped[str] = mapped_column(String(32))  # slack | teams | email | pagerduty
    config: Mapped[dict] = mapped_column(JSON, default=dict)  # URLs/keys — never logged
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    min_severity: Mapped[str] = mapped_column(String(16), default="high")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
class DNSRecord(Base):
    """A domain being tracked for DNS changes."""

    __tablename__ = "dns_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(256), unique=True, index=True)
    last_ips: Mapped[list] = mapped_column(JSON, default=list)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DNSChange(Base):
    """A detected DNS change for a tracked domain."""

    __tablename__ = "dns_changes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(256), index=True)
    added_ips: Mapped[list] = mapped_column(JSON, default=list)
    removed_ips: Mapped[list] = mapped_column(JSON, default=list)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
class PasteTerm(Base):
    """A term (domain/email/keyword) to monitor on paste sites."""

    __tablename__ = "paste_terms"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    term: Mapped[str] = mapped_column(String(256), unique=True)
    description: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PasteHit(Base):
    """A paste site hit for a monitored term (snippet only, not full content)."""

    __tablename__ = "paste_hits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    term: Mapped[str] = mapped_column(String(256), index=True)
    source: Mapped[str] = mapped_column(String(64))
    url: Mapped[str] = mapped_column(String(1024))
    snippet: Mapped[str] = mapped_column(String(256))  # max 200 chars
    found_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
class DnsStatsSnapshot(Base):
    """A point-in-time Pi-hole/AdGuard DNS stats snapshot."""

    __tablename__ = "dns_stats_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(String(16))
    total_queries: Mapped[int] = mapped_column(Integer)
    blocked_queries: Mapped[int] = mapped_column(Integer)
    block_percent: Mapped[float] = mapped_column(Float)
class ProxmoxSnapshot(Base):
    """A point-in-time snapshot of a Proxmox VM/CT state."""

    __tablename__ = "proxmox_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vmid: Mapped[int] = mapped_column(Integer, index=True)
    name: Mapped[str] = mapped_column(String(256))
    node: Mapped[str] = mapped_column(String(64))
    vm_type: Mapped[str] = mapped_column(String(8))
    status: Mapped[str] = mapped_column(String(32))
    cpu: Mapped[float | None] = mapped_column(Float)
    mem_mb: Mapped[float | None] = mapped_column(Float)
    maxmem_mb: Mapped[float | None] = mapped_column(Float)
    uptime_s: Mapped[int | None] = mapped_column(Integer)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
class ResponseAction(Base):
    """A human-approved response action (block IP, disable AD account, …).

    Lifecycle: pending → approved → executed (or failed) → reverted.
    Only admin-role users may approve and execute.
    """

    __tablename__ = "response_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # e.g. routeros_block, routeros_unblock, ad_disable, ad_enable
    kind: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # JSON params: {"ip": "1.2.3.4", "list_name": "soc-block"} or {"username": "jdoe"}
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    # pending / approved / executed / failed / reverted
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True)
    # free-text reason for creating the action
    reason: Mapped[str | None] = mapped_column(Text)
    # username who created / approved / executed
    created_by: Mapped[str | None] = mapped_column(String(128))
    approved_by: Mapped[str | None] = mapped_column(String(128))
    executed_by: Mapped[str | None] = mapped_column(String(128))
    # result dict returned by execute_action()
    result: Mapped[dict | None] = mapped_column(JSON)
    error: Mapped[str | None] = mapped_column(Text)
    # optional link back to the alert that triggered this
    alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("alerts.id", ondelete="SET NULL"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reverted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
class RouterSnapshot(Base):
    """A point-in-time RouterOS resource snapshot."""

    __tablename__ = "router_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cpu_load: Mapped[int] = mapped_column(Integer)
    free_memory: Mapped[int] = mapped_column(Integer)
    total_memory: Mapped[int] = mapped_column(Integer)
    uptime: Mapped[str] = mapped_column(String(64))
    version: Mapped[str] = mapped_column(String(64))
    board_name: Mapped[str] = mapped_column(String(128))
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
class SigmaRule(Base):
    """An imported Sigma detection rule stored in native condition format."""

    __tablename__ = "sigma_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sigma_id: Mapped[str | None] = mapped_column(String(64), unique=True)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), default="low")
    status: Mapped[str] = mapped_column(String(32), default="experimental")
    log_category: Mapped[str | None] = mapped_column(String(64))
    log_product: Mapped[str | None] = mapped_column(String(64))
    log_service: Mapped[str | None] = mapped_column(String(64))
    mitre_techniques: Mapped[list] = mapped_column(JSON, default=list)
    native_condition: Mapped[dict] = mapped_column(JSON)
    raw_sigma: Mapped[dict | None] = mapped_column(JSON)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
class Playbook(Base):
    """SOAR playbook: conditions + ordered action list."""

    __tablename__ = "playbooks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    description: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    priority: Mapped[int] = mapped_column(Integer, default=100)
    stop_on_match: Mapped[bool] = mapped_column(Boolean, default=True)
    conditions: Mapped[list] = mapped_column(JSON, default=list)
    actions: Mapped[list] = mapped_column(JSON, default=list)
    run_count: Mapped[int] = mapped_column(Integer, default=0)
    last_triggered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    runs: Mapped[list["PlaybookRun"]] = relationship(
        back_populates="playbook", cascade="all, delete-orphan"
    )


class PlaybookRun(Base):
    """Record of one playbook execution against a specific alert."""

    __tablename__ = "playbook_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    playbook_id: Mapped[int] = mapped_column(
        ForeignKey("playbooks.id", ondelete="CASCADE"), index=True
    )
    alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("alerts.id", ondelete="SET NULL"), index=True
    )
    status: Mapped[str] = mapped_column(String(16), default="success")  # success|partial|error
    action_log: Mapped[list] = mapped_column(JSON, default=list)
    triggered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    playbook: Mapped["Playbook"] = relationship(back_populates="runs")
class SyslogEntry(Base):
    """A received syslog message."""

    __tablename__ = "syslog_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    facility: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    severity_num: Mapped[int] = mapped_column(Integer)
    hostname: Mapped[str] = mapped_column(String(256), index=True)
    message: Mapped[str] = mapped_column(Text)
    source_ip: Mapped[str] = mapped_column(String(45))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
class UEBAProfile(Base):
    """Behavioral baseline profile for a subject (host/account).

    subject_key is host IP or username. profile JSON contains:
    source_ips, countries, hour_counts, event_count.
    """

    __tablename__ = "ueba_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_key: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    profile: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
class UpsSnapshot(Base):
    """A point-in-time UPS status snapshot from NUT."""

    __tablename__ = "ups_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(64))
    battery_charge: Mapped[float | None] = mapped_column(Float)
    battery_runtime: Mapped[int | None] = mapped_column(Integer)
    load: Mapped[float | None] = mapped_column(Float)
    input_voltage: Mapped[float | None] = mapped_column(Float)
    on_battery: Mapped[bool] = mapped_column(Boolean, default=False)
    low_battery: Mapped[bool] = mapped_column(Boolean, default=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
class UptimeMonitor(Base):
    """A host/service uptime monitor."""

    __tablename__ = "uptime_monitors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(256))
    host: Mapped[str] = mapped_column(String(256), index=True)
    check_type: Mapped[str] = mapped_column(String(16), default="ping")
    port: Mapped[int | None] = mapped_column(Integer)
    path: Mapped[str | None] = mapped_column(String(512))
    last_up: Mapped[bool | None] = mapped_column(Boolean)
    last_latency_ms: Mapped[float | None] = mapped_column(Float)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class UptimeResult(Base):
    """A single uptime check result."""

    __tablename__ = "uptime_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    monitor_id: Mapped[int] = mapped_column(Integer, index=True)
    host: Mapped[str] = mapped_column(String(256))
    check_type: Mapped[str] = mapped_column(String(16))
    up: Mapped[bool] = mapped_column(Boolean)
    latency_ms: Mapped[float | None] = mapped_column(Float)
    status_code: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(Text)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
class WanSnapshot(Base):
    """A WAN connectivity and speed measurement."""

    __tablename__ = "wan_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ping_up: Mapped[bool] = mapped_column(Boolean)
    avg_latency_ms: Mapped[float | None] = mapped_column(Float)
    http_up: Mapped[bool] = mapped_column(Boolean)
    http_latency_ms: Mapped[float | None] = mapped_column(Float)
    download_mbps: Mapped[float | None] = mapped_column(Float)
    upload_mbps: Mapped[float | None] = mapped_column(Float)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
