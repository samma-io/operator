"""The loop: claim jobs, start them through the local api, forward what the
scanners publish, and report each job finished.

Synchronous and built from collaborators (samma.io, the operator, the
cluster), so agent/tests can run it with fakes. agent.py calls tick() on a
timer and on_message() from the NATS subscription.
"""

import json
import logging
import threading
import time

from .http import HttpError
from .services import AGENT_TAG

SCANNER_NAME_ANNOTATION = "samma.io/scanner-name"
ID_ANNOTATION = "samma.io/samma-io-id"
INITIAL_SCAN_ANNOTATION = "samma.io/initial-scan"

# Below the app's limits (200 messages, 2 MB).
BATCH_MESSAGES = 100
BATCH_BYTES = 1024 * 1024
MAX_BUFFERED = 5000
# Messages still on their way when the last Job finishes.
SETTLE_SECONDS = 15
HEARTBEAT_SECONDS = 60


class Run(object):
    def __init__(self, job, started):
        self.id = job["id"]
        self.target_id = job["targetId"]
        self.target = job["target"]
        self.profile = job.get("profile") or "detect"
        self.started = started
        self.heartbeat_at = started
        self.messages = []
        self.seen = set()      # Scanners that had a Job
        self.failed = set()    # Jobs that failed
        self.succeeded = set()  # Jobs that succeeded
        self.finished_at = None


def job_state(job):
    """"succeeded", "failed" or None while it is running or waiting."""
    for condition in (job.get("status") or {}).get("conditions") or []:
        if condition.get("status") == "True":
            if condition.get("type") == "Complete":
                return "succeeded"
            if condition.get("type") == "Failed":
                return "failed"
    return None


def annotation(obj, name):
    return ((obj.get("metadata") or {}).get("annotations") or {}).get(name)


class Agent(object):
    def __init__(self, io, operator, cluster, capacity=2, job_timeout=7200, clock=time.monotonic, logger=None):
        self.io = io
        self.operator = operator
        self.cluster = cluster
        self.capacity = capacity
        self.job_timeout = job_timeout
        self.clock = clock
        self.log = logger or logging.getLogger("samma.agent")
        self.runs = {}  # target id -> Run
        self._lock = threading.Lock()

    # --- in -------------------------------------------------------------------

    def on_message(self, payload):
        """Keep a scanner message of a job in progress."""
        try:
            message = json.loads(payload.decode("utf-8"))
            target_id = message["samma-io"]["id"]
        except (UnicodeDecodeError, ValueError, KeyError, TypeError):
            return
        with self._lock:
            run = self.runs.get(target_id) if isinstance(target_id, str) else None
            if run is None:
                return
            if len(run.messages) >= MAX_BUFFERED:
                self.log.warning("Job %s: buffer full, message dropped", run.id)
                return
            run.messages.append(message)

    # --- loop -----------------------------------------------------------------

    def cleanup(self):
        """Remove the Scanners an earlier agent process left behind: their jobs
        come back from samma.io when the lease expires."""
        for scanner in self.cluster.scanners():
            spec = scanner.get("spec") or {}
            if AGENT_TAG in (spec.get("samma_io_tags") or []):
                self.operator.remove(spec.get("target"), spec.get("samma_io_id"))

    def tick(self):
        now = self.clock()
        if self.runs:
            scanners = self.cluster.scanners()
            jobs = self.cluster.jobs()
            for run in list(self.runs.values()):
                try:
                    self._advance(run, scanners, jobs, now)
                except HttpError as exc:
                    if exc.status == 404 and "/scanner/jobs/" in str(exc):
                        self.log.warning("Job %s is no longer ours, stopping", run.id)
                        self._drop(run)
                    else:
                        self.log.warning("Job %s: %s", run.id, exc)
        self._claim(now)

    def _claim(self, now):
        free = self.capacity - len(self.runs)
        if free <= 0:
            return
        for job in self.io.claim(free):
            run = Run(job, now)
            with self._lock:
                self.runs[run.target_id] = run
            try:
                # Scanners of an earlier scan of this target would not run again.
                self.operator.remove(run.target, run.target_id)
                self.operator.start(run.target, run.target_id, run.profile)
                self.log.info("Job %s: scanning %s", run.id, run.target)
            except HttpError as exc:
                self.log.error("Job %s: could not start: %s", run.id, exc)
                self._finish(run, False, "The scanner cluster could not start the scan")

    def _advance(self, run, scanners, jobs, now):
        if now - run.heartbeat_at >= HEARTBEAT_SECONDS:
            self.io.heartbeat(run.id)
            run.heartbeat_at = now
        self._flush(run)

        if now - run.started > self.job_timeout:
            self._finish(run, False, "The scan did not finish in time")
            return
        if not self._done(run, scanners, jobs):
            run.finished_at = None
            return
        if run.finished_at is None:
            run.finished_at = now
        if now - run.finished_at < SETTLE_SECONDS:
            return
        self._flush(run)
        if run.messages:
            return  # posting failed; try again on the next tick
        ok = bool(run.succeeded) or not run.failed
        self._finish(run, ok, None if ok else "Every scanner failed")

    def _done(self, run, scanners, jobs):
        """Every Scanner of the target has run and no Job is unfinished."""
        mine = [s for s in scanners if (s.get("spec") or {}).get("samma_io_id") == run.target_id]
        busy = set()
        for job in jobs:
            if annotation(job, ID_ANNOTATION) != run.target_id:
                continue
            name = annotation(job, SCANNER_NAME_ANNOTATION)
            run.seen.add(name)
            state = job_state(job)
            if state is None:
                busy.add(name)
            else:
                (run.succeeded if state == "succeeded" else run.failed).add(job["metadata"]["name"])
        if not mine or busy:
            return False
        for scanner in mine:
            name = scanner["metadata"]["name"]
            # A finished Job may be gone (TTL): remembered, or marked launched.
            if name not in run.seen and annotation(scanner, INITIAL_SCAN_ANNOTATION) != "launched":
                return False
        return True

    def _flush(self, run):
        while True:
            with self._lock:
                batch, size = [], 0
                for message in run.messages[:BATCH_MESSAGES]:
                    size += len(json.dumps(message))
                    if batch and size > BATCH_BYTES:
                        break
                    batch.append(message)
            if not batch:
                return
            try:
                answer = self.io.results(run.id, batch) or {}
            except HttpError as exc:
                # A batch samma.io cannot take would block the job for ever.
                if exc.status not in (400, 413):
                    raise
                self.log.error("Job %s: samma.io refused %d messages: %s", run.id, len(batch), exc)
                answer = {}
            for rejected in answer.get("rejected") or []:
                self.log.warning("Job %s: message refused: %s", run.id, rejected.get("reason"))
            with self._lock:
                del run.messages[:len(batch)]

    def _finish(self, run, ok, error):
        try:
            self.io.complete(run.id, ok, error)
        finally:
            self._drop(run)
        self.log.info("Job %s: %s", run.id, "done" if ok else error)

    def _drop(self, run):
        with self._lock:
            self.runs.pop(run.target_id, None)
        try:
            self.operator.remove(run.target, run.target_id)
        except HttpError as exc:
            self.log.warning("Could not remove the Scanners for %s: %s", run.target, exc)
