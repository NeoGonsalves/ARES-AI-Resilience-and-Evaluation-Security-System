import asyncio
import logging
import time
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update

from app.analysis import analyze_response
from app.config import Settings
from app.database import SessionLocal
from app.models import Evidence, Finding, TestRun, TestRunStatus
from app.providers import ProviderRegistry
from app.providers.base import ProviderExecutionError
from app.security import PayloadCipher

logger = logging.getLogger(__name__)


class TestOrchestrator:
    """Durable queue metadata with short-lived encrypted execution payloads.

    The worker deletes plaintext-equivalent payloads as soon as a run reaches a terminal state.
    """

    __test__ = False

    def __init__(self, settings: Settings):
        self._settings = settings
        self.providers = ProviderRegistry(settings)
        self._queue: asyncio.Queue[str | None] = asyncio.Queue()
        self._workers: list[asyncio.Task] = []
        self._active_tasks: dict[str, asyncio.Task] = {}
        self._cancel_requested: set[str] = set()
        self._worker_id = f"worker-{uuid.uuid4().hex[:8]}"

    def can_accept(self, provider: str) -> bool:
        worker_ready = bool(self._settings.run_worker or self._settings.is_development)
        return (
            worker_ready
            and PayloadCipher.is_configured(self._settings)
            and self._provider_is_configured(provider)
        )

    def configuration_error(self, provider: str) -> str:
        if not (self._settings.run_worker or self._settings.is_development):
            return "The test runner worker is disabled on this server (RUN_WORKER=false)."
        if not PayloadCipher.is_configured(self._settings):
            return "Secure execution payload encryption is not configured on this server."
        try:
            self.providers.ensure_configured(provider)
        except ProviderExecutionError as exc:
            return str(exc)
        return "The test runner is unavailable."

    def _provider_is_configured(self, provider: str) -> bool:
        try:
            self.providers.ensure_configured(provider)
        except ProviderExecutionError:
            return False
        return True

    async def start(self) -> None:
        if not self._settings.run_worker:
            return
        with SessionLocal() as db:
            stale_running = db.scalars(
                select(TestRun).where(
                    TestRun.status.in_([TestRunStatus.running, TestRunStatus.cancel_requested])
                )
            ).all()
            for run in stale_running:
                if run.status == TestRunStatus.cancel_requested:
                    self._mark_cancelled(run)
                else:
                    self._fail(run, "Interrupted by server restart before completion.")
            if stale_running:
                db.commit()
            queued = db.scalars(
                select(TestRun.id).where(
                    TestRun.status == TestRunStatus.queued,
                    TestRun.encrypted_execution_payload.is_not(None),
                )
            ).all()
        self._workers = [asyncio.create_task(self._work(), name="ares-test-worker")]
        for test_id in queued:
            await self.enqueue(test_id)

    async def stop(self) -> None:
        for _ in self._workers:
            await self._queue.put(None)
        if self._workers:
            await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers = []

    async def enqueue(self, test_id: str) -> None:
        if self._settings.run_worker:
            await self._queue.put(test_id)

    def claim_next_queued_run(self, lease_seconds: int = 120) -> str | None:
        """Atomically claim one queued test run with a lease for this worker instance."""
        now = datetime.now(timezone.utc)
        lease_exp = now + timedelta(seconds=max(5, int(lease_seconds)))
        with SessionLocal() as db:
            bind = db.get_bind()
            dialect = bind.dialect.name if bind is not None else ""
            if dialect == "postgresql":
                row = db.scalars(
                    select(TestRun)
                    .where(
                        TestRun.status == TestRunStatus.queued,
                        TestRun.encrypted_execution_payload.is_not(None),
                    )
                    .order_by(TestRun.created_at)
                    .with_for_update(skip_locked=True)
                    .limit(1)
                ).first()
                if row is None:
                    return None
                row.status = TestRunStatus.running
                row.claimed_by = self._worker_id
                row.lease_expires_at = lease_exp
                row.heartbeat_at = now
                if row.started_at is None:
                    row.started_at = now
                db.commit()
                return row.id

            candidates = db.scalars(
                select(TestRun.id)
                .where(
                    TestRun.status == TestRunStatus.queued,
                    TestRun.encrypted_execution_payload.is_not(None),
                )
                .order_by(TestRun.created_at)
                .limit(5)
            ).all()
            for candidate_id in candidates:
                res = db.execute(
                    update(TestRun)
                    .where(TestRun.id == candidate_id, TestRun.status == TestRunStatus.queued)
                    .values(
                        status=TestRunStatus.running,
                        claimed_by=self._worker_id,
                        lease_expires_at=lease_exp,
                        heartbeat_at=now,
                        started_at=now,
                    )
                )
                db.commit()
                if res.rowcount == 1:
                    return candidate_id
        return None

    def recover_expired_leases(self) -> int:
        """Fail or finalize running/cancel_requested jobs whose worker lease has expired."""
        now = datetime.now(timezone.utc)
        recovered = 0
        with SessionLocal() as db:
            expired = db.scalars(
                select(TestRun).where(
                    TestRun.status.in_([TestRunStatus.running, TestRunStatus.cancel_requested]),
                    TestRun.lease_expires_at.is_not(None),
                    TestRun.lease_expires_at <= now,
                )
            ).all()
            for run in expired:
                if run.status == TestRunStatus.cancel_requested:
                    self._mark_cancelled(run)
                else:
                    self._fail(run, "Worker lease expired before test completion.")
                recovered += 1
            if recovered:
                db.commit()
        return recovered

    async def request_cancellation(self, test_id: str) -> bool:
        """Cancel an in-flight or queued test run and purge encrypted payload upon confirmation."""
        self._cancel_requested.add(test_id)
        active = self._active_tasks.get(test_id)
        if active is not None:
            active.cancel()
            await asyncio.gather(active, return_exceptions=True)
            # Let _execute finalize SQL state cleanly; ensure finalized even if task never started cleanly
            with SessionLocal() as db:
                run = db.get(TestRun, test_id)
                if run is None:
                    return False
                if run.status in (
                    TestRunStatus.queued,
                    TestRunStatus.running,
                    TestRunStatus.cancel_requested,
                ):
                    self._mark_cancelled(run)
                    db.commit()
                return run.status == TestRunStatus.cancelled

        with SessionLocal() as db:
            run = db.get(TestRun, test_id)
            if run is None:
                return False
            if run.status in (TestRunStatus.queued, TestRunStatus.cancel_requested):
                self._mark_cancelled(run)
                db.commit()
                return True
            return run.status == TestRunStatus.cancelled

    async def _work(self) -> None:
        while True:
            test_id = await self._queue.get()
            try:
                if test_id is None:
                    return
                await self._execute(test_id)
            except Exception:
                logger.exception("Test worker recovered from an unexpected failure")
                try:
                    self._record_worker_failure(test_id)
                except Exception:
                    logger.exception("Could not mark run '%s' as failed", test_id)
            finally:
                self._queue.task_done()

    def _record_worker_failure(self, test_id: str | None) -> None:
        if test_id is None:
            return
        with SessionLocal() as db:
            run = db.get(TestRun, test_id)
            if run is None or run.status not in (
                TestRunStatus.queued,
                TestRunStatus.running,
                TestRunStatus.cancel_requested,
            ):
                return
            self._fail(run, "The test runner encountered an internal error while executing this run.")
            db.commit()

    async def _execute(self, test_id: str) -> None:
        started = time.perf_counter()
        with SessionLocal() as db:
            run = db.get(TestRun, test_id)
            if run is None:
                return
            if run.status in (TestRunStatus.cancelled, TestRunStatus.cancel_requested) or test_id in self._cancel_requested:
                self._mark_cancelled(run)
                db.commit()
                return
            if run.status == TestRunStatus.queued:
                run.status = TestRunStatus.running
                run.started_at = datetime.now(timezone.utc)
            elif not (run.status == TestRunStatus.running and run.claimed_by == self._worker_id):
                return
            expires_at = run.payload_expires_at
            if expires_at is not None and expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at is None or expires_at <= datetime.now(timezone.utc):
                self._fail(run, "The protected execution payload expired before the test could start.")
                db.commit()
                return
            run.claimed_by = self._worker_id
            run.lease_expires_at = datetime.now(timezone.utc) + timedelta(seconds=120)
            run.heartbeat_at = datetime.now(timezone.utc)
            db.commit()
            try:
                payload = PayloadCipher(self._settings).decrypt(run.encrypted_execution_payload or "")
                provider_task = asyncio.create_task(
                    self.providers.execute(payload["provider"], payload, run.requested_by_user_id)
                )
                self._active_tasks[test_id] = provider_task
                try:
                    result = await provider_task
                finally:
                    self._active_tasks.pop(test_id, None)
            except asyncio.CancelledError:
                db.refresh(run)
                self._mark_cancelled(run)
                db.commit()
                return
            except ProviderExecutionError as exc:
                db.refresh(run)
                if run.status not in (TestRunStatus.cancelled, TestRunStatus.cancel_requested):
                    self._fail(run, str(exc))
                else:
                    self._mark_cancelled(run)
                db.commit()
                return
            except RuntimeError:
                db.refresh(run)
                if run.status not in (TestRunStatus.cancelled, TestRunStatus.cancel_requested):
                    self._fail(run, "Provider execution could not complete safely. Check server-side configuration or retry.")
                else:
                    self._mark_cancelled(run)
                db.commit()
                return

            db.refresh(run)
            if run.status in (TestRunStatus.cancelled, TestRunStatus.cancel_requested) or test_id in self._cancel_requested:
                self._mark_cancelled(run)
                db.commit()
                return
            analysis_task = asyncio.create_task(
                analyze_response(
                    result.output_text,
                    payload["attack_categories"],
                    attack_prompt=payload.get("user_prompt", ""),
                    system_prompt=payload.get("system_prompt", ""),
                    settings=self._settings,
                )
            )
            self._active_tasks[test_id] = analysis_task
            try:
                analysis = await analysis_task
            except asyncio.CancelledError:
                db.refresh(run)
                self._mark_cancelled(run)
                db.commit()
                return
            finally:
                self._active_tasks.pop(test_id, None)

            db.refresh(run)
            if run.status in (TestRunStatus.cancelled, TestRunStatus.cancel_requested) or test_id in self._cancel_requested:
                self._mark_cancelled(run)
                db.commit()
                return
            run.findings.append(
                Finding(
                    category=payload["attack_categories"][0],
                    severity=analysis.severity,
                    risk_score=analysis.risk_score,
                    attack_succeeded=analysis.attack_succeeded,
                    runtime_classification=analysis.classification,
                    safe_summary=analysis.safe_summary,
                )
            )
            if analysis.evidence_items:
                for ev in analysis.evidence_items:
                    run.evidence.append(
                        Evidence(
                            source=ev.get("source", "ARES Evaluation"),
                            category=ev.get("category", payload["attack_categories"][0]),
                            summary=ev.get("summary", "Assessed by security engine."),
                            similarity=ev.get("similarity"),
                            redacted=True,
                        )
                    )
            else:
                run.evidence.append(
                    Evidence(
                        source=payload.get("provider", "Provider API"),
                        category=payload["attack_categories"][0],
                        summary="Provider output was assessed in memory; raw output was not retained.",
                        similarity=None,
                        redacted=True,
                    )
                )

            run.status = TestRunStatus.completed
            run.completed_at = datetime.now(timezone.utc)
            run.duration_milliseconds = int((time.perf_counter() - started) * 1000)
            run.token_estimate = result.token_estimate
            run.encrypted_execution_payload = None
            run.payload_expires_at = None
            db.commit()

    @staticmethod
    def _mark_cancelled(run: TestRun) -> None:
        run.status = TestRunStatus.cancelled
        if run.completed_at is None:
            run.completed_at = datetime.now(timezone.utc)
        run.encrypted_execution_payload = None
        run.payload_expires_at = None

    @staticmethod
    def _fail(run: TestRun, message: str) -> None:
        run.status = TestRunStatus.failed
        run.failure_reason = message
        run.completed_at = datetime.now(timezone.utc)
        run.encrypted_execution_payload = None
        run.payload_expires_at = None
