"""JSON over HTTP with a bearer token, standard library only. The token never
appears in a message or an exception."""

import json
import urllib.error
import urllib.request


class HttpError(Exception):
    """``status`` is the HTTP status, or None for a network error."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class Client(object):
    def __init__(self, base_url, token, headers=None, timeout=20, opener=None):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.headers = dict(headers or {})
        self.timeout = timeout
        self._open = opener or urllib.request.urlopen

    def request(self, method, path, body=None):
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json",
                   "Content-Type": "application/json"}
        headers.update(self.headers)
        data = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with self._open(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8") or "null")
        except urllib.error.HTTPError as exc:
            exc.close()
            raise HttpError("{0} {1}: HTTP {2}".format(method, path, exc.code), exc.code)
        except (urllib.error.URLError, OSError) as exc:
            raise HttpError("{0} {1}: {2}".format(method, path, getattr(exc, "reason", exc)))
        except ValueError:
            raise HttpError("{0} {1}: response is not JSON".format(method, path))
