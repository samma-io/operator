"""samma.io and the local samma-api, as the agent uses them."""

from .http import Client, HttpError

# Marks the Scanners this agent made, so a restart can remove them.
AGENT_TAG = "samma-agent"


class SammaIo(object):
    """/api/v1/scanner/* with a scanner key."""

    def __init__(self, base_url, key, cluster="", version="dev", client=None):
        headers = {"User-Agent": "samma-agent/{0}".format(version)}
        if cluster:
            headers["X-Samma-Cluster"] = cluster
            headers["X-Samma-Version"] = version
        self.client = client or Client(base_url, key, headers)

    def claim(self, capacity):
        body = self.client.request("POST", "/api/v1/scanner/jobs/claim", {"capacity": capacity})
        return (body or {}).get("jobs") or []

    def heartbeat(self, job_id):
        self.client.request("POST", "/api/v1/scanner/jobs/{0}/heartbeat".format(job_id), {})

    def results(self, job_id, messages):
        return self.client.request("POST", "/api/v1/scanner/jobs/{0}/results".format(job_id), {"messages": messages})

    def complete(self, job_id, ok, error=None):
        body = {"status": "done" if ok else "failed"}
        if error:
            body["error"] = error
        self.client.request("POST", "/api/v1/scanner/jobs/{0}/complete".format(job_id), body)


class Operator(object):
    """The samma-api in this cluster: it validates the target and creates the
    Scanners the operator runs."""

    def __init__(self, base_url, token, client=None):
        self.client = client or Client(base_url, token)

    def start(self, target, target_id, profile):
        return self.client.request("PUT", "/target", {
            "target": target,
            "samma_io_id": target_id,
            "profile": profile,
            "samma_io_tags": "samma," + AGENT_TAG,
            # samma.io owns the schedule; the Scanner is removed after the scan.
            "scheduler": "@yearly",
        })

    def remove(self, target, target_id):
        try:
            self.client.request("DELETE", "/target", {"target": target, "samma_io_id": target_id})
        except HttpError as exc:
            if exc.status != 404:
                raise
