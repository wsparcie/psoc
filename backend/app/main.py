"""FastAPI application entry point."""

import os
import threading
import time

from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware

from app import db
from app.agents.api import router as agents_router
from app.agents.planner import planner_from_client
from app.agents.planner_api import router as planner_router
from app.agents.planner_exec import make_planner_executor
from app.agents.vcs import GiteaVCS
from app.api_scan.api import router as api_scan_router
from app.audit_api import router as audit_router
from app.auth import build_router
from app.config import Settings
from app.cve.api import router as cve_router
from app.findings_api import assets_router, router as findings_router
from app.insights_api import router as insights_router
from app.intel.api import router as intel_router
from app.lab.api import router as lab_router
from app.jobs.api import router as jobs_router
from app.jobs.pipeline_api import router as pipeline_router
from app.jobs.pipeline import make_executor
from app.jobs.tools import default_tools
from app.llm.client import LLMClient
from app.mcp.http_api import router as mcp_router
from app.mcp.server import McpServer
from app.notify import WebhookNotifier
from app.reports.mailer import SmtpMailer
from app.reports.schedules_api import router as report_schedules_router, runs_router as report_runs_router
from app.compliance.api import router as compliance_router
from app.ct.api import router as ct_router
from app.reports.api import router as reports_router
from app.yara.api import router as yara_router
from app.soc.exceptions_api import router as exceptions_router
from app.backup.api import router as backup_router
from app.certmon.api import router as certmon_router
from app.windows.api import router as windows_router
from app.trivy.api import router as trivy_router
from app.netmap.api import router as netmap_router
from app.docker.api import router as docker_router
from app.evidence.api import router as evidence_router
from app.hibp.api import router as hibp_router
from app.suppliers.api import router as suppliers_router
from app.misp.api import router as misp_router
from app.netflow.api import router as netflow_router
from app.notify.api import router as notify_router
from app.dns.api import router as dns_router
from app.paste.api import router as paste_router
from app.pihole.api import router as pihole_router
from app.metrics import router as metrics_router, PrometheusMiddleware
from app.proxmox.api import router as proxmox_router
from app.response.api import router as response_router
from app.routeros.api import router as routeros_router
from app.sigma.api import router as sigma_router
from app.soar.api import router as soar_router
from app.syslog.api import router as syslog_router
from app.totp.api import router as totp_router
from app.ueba.api import router as ueba_router
from app.ups.api import router as ups_router
from app.uptime.api import router as uptime_router
from app.wan.api import router as wan_router
from app.scope_api import router as scope_router
from app.security import AuthMiddleware, LoginRateLimiter, SecurityHeadersMiddleware
from app.soc.api import (
    canary_router,
    detection_router,
    hunt_router,
    ioc_router,
    killchain_router,
    lateral_router,
    risk_router,
    router as alerts_router,
)
from app.users_api import router as users_router
from app.views_api import router as views_router


_UNSET = object()


def _start_report_scheduler(app: FastAPI) -> None:
    """Launch a daemon thread that calls run_due() on a configurable interval."""
    from app.reports.scheduler import run_due

    mailer = getattr(app.state, "mailer", None)
    if mailer is None or not mailer.configured:
        return

    interval = int(os.environ.get("REPORT_SCHEDULER_INTERVAL", "60"))
    session_factory = app.state.session_factory

    def _loop() -> None:
        while True:
            try:
                run_due(session_factory, mailer)
            except Exception:
                pass
            time.sleep(interval)

    t = threading.Thread(target=_loop, daemon=True, name="report-scheduler")
    t.start()
def _start_syslog_receiver(app: FastAPI) -> None:
    """Start the UDP syslog receiver daemon thread."""
    from app.syslog.receiver import start_receiver, SyslogMessage
    from app.syslog.api import _store_and_alert

    def _handle(msg: SyslogMessage) -> None:
        try:
            session_factory = app.state.session_factory
            with session_factory() as session:
                _store_and_alert(session, msg)
                session.commit()
        except Exception:
            pass

    start_receiver(_handle)


def create_app(
    settings: Settings | None = None,
    db_factory=None,
    tools=None,
    llm=None,
    verifier_executor=None,
    remediation_vcs=_UNSET,
    intel_fetcher=None,
    password_cracker=None,
    planner=None,
    planner_executor=None,
    api_fetcher=None,
    oidc_transport=None,
    notifier=None,
    mailer=None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(title="soc-center", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.session_factory = (
        db_factory
        if db_factory is not None
        else db.LazySessionFactory(settings.database_url)
    )

    limiter = LoginRateLimiter(settings.login_max_attempts, settings.login_window_seconds)
    app.state.login_limiter = limiter
    app.state.tools = tools if tools is not None else default_tools()
    if llm is None:
        candidate = LLMClient.from_env()
        llm = candidate if candidate.base_url else None
    app.state.llm = llm
    app.state.verifier_executor = verifier_executor or make_executor(
        app.state.session_factory, tools=app.state.tools
    )
    app.state.planner = planner if planner is not None else planner_from_client(llm)
    app.state.planner_executor = planner_executor or make_planner_executor(
        app.state.session_factory, tools=app.state.tools
    )
    app.state.api_fetcher = api_fetcher
    app.state.oidc_transport = oidc_transport
    app.state.mcp_http = McpServer(
        app.state.session_factory, allow_actions=settings.mcp_allow_actions
    )
    app.state.mcp_sessions = {}
    app.state.notifier = (
        notifier if notifier is not None else WebhookNotifier(settings.webhook_url)
    )
    app.state.mailer = mailer if mailer is not None else SmtpMailer.from_env()
    if remediation_vcs is _UNSET:
        remediation_vcs = GiteaVCS.from_env()
    app.state.remediation_vcs = remediation_vcs
    app.state.intel_fetcher = intel_fetcher
    app.state.password_cracker = password_cracker

    # AuthMiddleware must be inside SessionMiddleware so the session is already
    # loaded when the guard runs. Starlette wraps the last-added middleware
    # outermost, so add the guard first and the session middleware second.
    app.add_middleware(AuthMiddleware, settings=settings)
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.session_secret,
        session_cookie=settings.session_cookie,
        max_age=settings.session_max_age,
        same_site="lax",
        https_only=settings.session_https_only,
    )
    app.add_middleware(SecurityHeadersMiddleware)

    # Start background report scheduler thread (runs run_due on a timer).
    # Only activated when SMTP is configured to avoid log noise in dev.
    _start_report_scheduler(app)
    _start_syslog_receiver(app)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(build_router(settings, limiter))
    app.include_router(scope_router)
    app.include_router(findings_router)
    app.include_router(assets_router)
    app.include_router(jobs_router)
    app.include_router(pipeline_router)
    app.include_router(cve_router)
    app.include_router(alerts_router)
    app.include_router(risk_router)
    app.include_router(detection_router)
    app.include_router(killchain_router)
    app.include_router(lateral_router)
    app.include_router(hunt_router)
    app.include_router(canary_router)
    app.include_router(ioc_router)
    app.include_router(agents_router)
    app.include_router(planner_router)
    app.include_router(users_router)
    app.include_router(views_router)
    app.include_router(audit_router)
    app.include_router(api_scan_router)
    app.include_router(insights_router)
    app.include_router(mcp_router)
    app.include_router(reports_router)
    app.include_router(yara_router)
    app.include_router(exceptions_router)
    app.include_router(backup_router)
    app.include_router(certmon_router)
    app.include_router(windows_router)
    app.include_router(compliance_router)
    app.include_router(trivy_router)
    app.include_router(ct_router)
    app.include_router(netmap_router)
    app.include_router(docker_router)
    app.include_router(evidence_router)
    app.include_router(hibp_router)
    app.include_router(suppliers_router)
    app.include_router(misp_router)
    app.include_router(netflow_router)
    app.include_router(notify_router)
    app.include_router(dns_router)
    app.include_router(paste_router)
    app.include_router(pihole_router)
    app.include_router(metrics_router)
    app.add_middleware(PrometheusMiddleware)
    app.include_router(proxmox_router)
    app.include_router(response_router)
    app.include_router(routeros_router)
    app.include_router(sigma_router)
    app.include_router(soar_router)
    app.include_router(syslog_router)
    app.include_router(totp_router)
    app.include_router(ueba_router)
    app.include_router(ups_router)
    app.include_router(uptime_router)
    app.include_router(wan_router)
    app.include_router(report_schedules_router)
    app.include_router(report_runs_router)
    app.include_router(intel_router)
    app.include_router(lab_router)
    return app


app = create_app()
