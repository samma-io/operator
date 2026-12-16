"""Scanners and scan Jobs of this namespace, read through the API server with
the pod's ServiceAccount token, using urllib only."""

import json
import ssl
import urllib.parse
import urllib.request

SERVICE_ACCOUNT_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
LABEL_SCANNER = "samma.io/scanner"


class Cluster(object):
    def __init__(self, namespace, host, port, timeout=15):
        self.namespace = namespace
        self.base = "https://{0}:{1}".format("[{0}]".format(host) if ":" in host else host, port)
        self.context = ssl.create_default_context(cafile=SERVICE_ACCOUNT_DIR + "/ca.crt")
        self.timeout = timeout

    def scanners(self):
        return self._list("/apis/samma.io/v1/namespaces/{0}/scanner".format(self.namespace))

    def jobs(self):
        return self._list("/apis/batch/v1/namespaces/{0}/jobs".format(self.namespace),
                          {"labelSelector": LABEL_SCANNER})

    def _list(self, path, query=None):
        # Read the token per call: the kubelet rotates it.
        with open(SERVICE_ACCOUNT_DIR + "/token") as handle:
            token = handle.read().strip()
        if query:
            path += "?" + urllib.parse.urlencode(query)
        request = urllib.request.Request(self.base + path, headers={"Authorization": "Bearer " + token})
        with urllib.request.urlopen(request, timeout=self.timeout, context=self.context) as response:
            return json.loads(response.read().decode("utf-8")).get("items") or []
