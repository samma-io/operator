"""The agent loop with fakes: no cluster, no network.

    python3 -m unittest discover -s agent/tests -t agent
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "code"))

from samma_agent.agent import Agent  # noqa: E402
from samma_agent.config import Config  # noqa: E402
from samma_agent.http import HttpError  # noqa: E402

JOB = {"id": "j1", "targetId": "t1", "target": "example.com", "profile": "detect"}


class FakeIo(object):
    def __init__(self, jobs=(JOB,)):
        self.queue = list(jobs)
        self.posted, self.completed, self.beats = [], [], 0
        self.error = None

    def claim(self, capacity):
        jobs, self.queue = self.queue[:capacity], self.queue[capacity:]
        return jobs

    def heartbeat(self, job_id):
        if self.error:
            raise self.error
        self.beats += 1

    def results(self, job_id, messages):
        if self.error:
            raise self.error
        self.posted.extend(messages)
        return {"accepted": len(messages), "rejected": []}

    def complete(self, job_id, ok, error=None):
        self.completed.append((job_id, ok))


class FakeOperator(object):
    def __init__(self):
        self.started, self.removed = [], []

    def start(self, target, target_id, profile):
        self.started.append((target, target_id, profile))

    def remove(self, target, target_id):
        self.removed.append(target_id)


class FakeCluster(object):
    def __init__(self):
        self.scanner_list, self.job_list = [], []

    def scanners(self):
        return self.scanner_list

    def jobs(self):
        return self.job_list


def scanner(name, launched=True, target_id="t1", tags=("samma", "samma-agent")):
    return {"metadata": {"name": name, "annotations": {"samma.io/initial-scan": "launched" if launched else "queued"}},
            "spec": {"target": "example.com", "samma_io_id": target_id, "samma_io_tags": list(tags)}}


def job(scanner_name, state=None, target_id="t1"):
    conditions = [{"type": state, "status": "True"}] if state else []
    return {"metadata": {"name": "job-" + scanner_name, "annotations": {
        "samma.io/samma-io-id": target_id, "samma.io/scanner-name": scanner_name}},
        "status": {"conditions": conditions}}


def message(target_id="t1"):
    return json.dumps({"host": "example.com", "samma-io": {"id": target_id}}).encode()


class AgentTest(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.io, self.operator, self.cluster = FakeIo(), FakeOperator(), FakeCluster()
        self.agent = Agent(self.io, self.operator, self.cluster, capacity=2, job_timeout=1000, clock=lambda: self.now)
        self.agent.tick()

    def tick(self, seconds=20):
        self.now += seconds
        self.agent.tick()

    def test_claimed_job_is_started_and_messages_forwarded(self):
        self.assertEqual(self.operator.started, [("example.com", "t1", "detect")])
        self.agent.on_message(message())
        self.agent.on_message(message("someone-else"))
        self.agent.on_message(b"not json")
        self.tick()
        self.assertEqual(len(self.io.posted), 1)

    def test_completes_when_every_scanner_finished(self):
        self.cluster.scanner_list = [scanner("a"), scanner("b")]
        self.cluster.job_list = [job("a", "Complete"), job("b")]
        self.tick()
        self.tick()
        self.assertEqual(self.io.completed, [])
        self.cluster.job_list = [job("a", "Complete"), job("b", "Failed")]
        self.tick()
        self.assertEqual(self.io.completed, [], "waits for late messages")
        self.tick()
        self.assertEqual(self.io.completed, [("j1", True)])
        self.assertIn("t1", self.operator.removed)

    def test_queued_scanner_is_not_done(self):
        self.cluster.scanner_list = [scanner("a"), scanner("b", launched=False)]
        self.cluster.job_list = [job("a", "Complete")]
        self.tick()
        self.tick()
        self.assertEqual(self.io.completed, [])

    def test_all_failed_is_a_failed_job(self):
        self.cluster.scanner_list = [scanner("a")]
        self.cluster.job_list = [job("a", "Failed")]
        self.tick()
        self.tick()
        self.assertEqual(self.io.completed, [("j1", False)])

    def test_timeout(self):
        self.tick(2000)
        self.assertEqual(self.io.completed, [("j1", False)])

    def test_lost_job_is_dropped(self):
        self.io.error = HttpError("POST /api/v1/scanner/jobs/j1/heartbeat: HTTP 404", 404)
        self.tick(100)
        self.assertEqual(self.agent.runs, {})
        self.assertEqual(self.io.completed, [])

    def test_messages_are_kept_when_posting_fails(self):
        self.agent.on_message(message())
        self.io.error = HttpError("POST /api/v1/scanner/jobs/j1/results: HTTP 503", 503)
        self.tick()
        self.io.error = None
        self.tick()
        self.assertEqual(len(self.io.posted), 1)

    def test_cleanup_removes_only_its_own_scanners(self):
        self.cluster.scanner_list = [scanner("a", target_id="old"), scanner("b", target_id="ingress", tags=("samma",))]
        self.operator.removed = []
        self.agent.cleanup()
        self.assertEqual(self.operator.removed, ["old"])


class ConfigTest(unittest.TestCase):
    def test_refuses_plain_http_and_missing_key(self):
        problems = Config({"SAMMA_IO_API_URL": "http://www.samma.io", "SAMMA_API_TOKEN": "x"}).problems()
        self.assertEqual(len(problems), 2)


if __name__ == "__main__":
    unittest.main()
