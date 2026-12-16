"""samma agent: fetches this cluster's scans from samma.io and sends the
results back. The logic is in samma_agent/agent.py; this file is the wiring.
"""

import asyncio
import logging
import os
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from samma_agent.agent import Agent  # noqa: E402
from samma_agent.config import Config  # noqa: E402
from samma_agent.kube import Cluster  # noqa: E402
from samma_agent.services import Operator, SammaIo  # noqa: E402

log = logging.getLogger("samma.agent")


class Health(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path in ("/healthz", "/readyz") else 404)
        self.end_headers()

    def log_message(self, *args):
        pass


async def run(config):
    import nats  # third-party, installed in the image

    agent = Agent(
        SammaIo(config.io_url, config.scanner_key, cluster=config.cluster_name, version=config.version),
        Operator(config.api_url, config.api_token),
        Cluster(config.namespace, os.environ["KUBERNETES_SERVICE_HOST"], os.environ.get("KUBERNETES_SERVICE_PORT", "443")),
        capacity=config.capacity,
        job_timeout=config.job_timeout_seconds,
    )

    options = {"servers": [config.nats_url], "name": "samma-agent", "max_reconnect_attempts": -1}
    if config.nats_user:
        options.update(user=config.nats_user, password=config.nats_password)
    nc = await nats.connect(**options)

    async def handler(msg):
        agent.on_message(msg.data)

    for subject in (config.nats_subject, config.nats_subject + ".>"):
        await nc.subscribe(subject, cb=handler)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for name in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(name, stop.set)

    cleaned = False
    while not stop.is_set():
        try:
            if not cleaned:
                await loop.run_in_executor(None, agent.cleanup)
                cleaned = True
            await loop.run_in_executor(None, agent.tick)
        except Exception as exc:  # the next tick may work
            log.warning("tick failed: %s", exc)
        # Short while scanning, so results and completion are not late.
        wait = 10 if agent.runs else config.poll_interval_seconds
        try:
            await asyncio.wait_for(stop.wait(), wait)
        except asyncio.TimeoutError:
            pass
    await nc.drain()


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    config = Config()
    server = ThreadingHTTPServer(("0.0.0.0", config.metrics_port), Health)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    problems = config.problems()
    if problems:
        for problem in problems:
            log.error("%s", problem)
        sys.exit(1)
    log.info("samma agent %s (cluster %s): work from %s", config.version, config.cluster_name or "unnamed", config.io_url)
    asyncio.run(run(config))


if __name__ == "__main__":
    main()
