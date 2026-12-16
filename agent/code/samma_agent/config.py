"""Agent settings, read from the environment once at startup."""

import os
from urllib.parse import urlsplit


class Config(object):
    def __init__(self, environ=None):
        env = os.environ if environ is None else environ

        def text(name, default=""):
            value = env.get(name)
            return default if value is None else value.strip()

        def number(name, default, minimum):
            try:
                return max(minimum, int(text(name)))
            except ValueError:
                return default

        self.io_url = text("SAMMA_IO_API_URL", "https://www.samma.io").rstrip("/")
        self.scanner_key = text("SAMMA_SCANNER_KEY")
        self.cluster_name = text("SAMMA_CLUSTER_NAME")
        self.version = text("SAMMA_VERSION") or "dev"
        self.api_url = text("SAMMA_API_URL", "http://samma-api:8080").rstrip("/")
        self.api_token = text("SAMMA_API_TOKEN")
        self.namespace = text("SAMMA_NAMESPACE", "samma-io")
        self.nats_url = text("NATS_URL", "nats://nats:4222")
        self.nats_subject = text("NATS_SUBJECT", "samma-io.scan").rstrip(".") or "samma-io.scan"
        self.nats_user = text("NATS_USER")
        self.nats_password = env.get("NATS_PASSWORD", "") or ""
        # How many targets are scanned at once.
        self.capacity = number("AGENT_CAPACITY", 2, 1)
        self.poll_interval_seconds = number("POLL_INTERVAL_SECONDS", 30, 5)
        self.job_timeout_seconds = number("JOB_TIMEOUT_SECONDS", 7200, 300)
        self.metrics_port = number("METRICS_PORT", 9100, 0)

    def problems(self):
        """What keeps the agent from working, as sentences; [] is fine."""
        found = []
        if not self.scanner_key:
            found.append("SAMMA_SCANNER_KEY is empty: create a scanner key on the samma.io scanners page")
        parts = urlsplit(self.io_url)
        local = parts.hostname in ("localhost", "127.0.0.1")
        if not parts.netloc or (parts.scheme != "https" and not local):
            found.append("SAMMA_IO_API_URL must be an https URL, got {0!r}".format(self.io_url))
        if not self.api_token:
            found.append("SAMMA_API_TOKEN is empty: the local api needs it")
        return found
