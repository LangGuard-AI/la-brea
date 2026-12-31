"""local/shim.py as a process: it serves a second client while the first keeps its connection, and
it writes the fake IP sets of one or two blocking targets to its state file."""

import http.client
import json
import os
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit

from helpers import OBJECTS, ROOT, TOKEN, app, indicator


class Shim(unittest.TestCase):
    def start(self, d, *extra):
        state = os.path.join(d, "state.json")
        p = subprocess.Popen([sys.executable, os.path.join(ROOT, "local", "shim.py"), "--port", "0", "--token", TOKEN,
                              "--state", state, *extra],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        line = p.stdout.readline()
        self.assertTrue(line.startswith("ready "), line)
        return urlsplit(line.split()[1]), state

    def test_second_client(self):
        # La Brea's push keeps its HTTP/1.1 connection open between requests. A curl of
        # /_shim/sweep, or a second La Brea, must not wait until that connection closes.
        with tempfile.TemporaryDirectory() as d:
            url, _ = self.start(d)
            first = http.client.HTTPConnection(url.hostname, url.port, timeout=5)
            self.addCleanup(first.close)
            first.request("GET", "/taxii2/labrea/", headers={"Authorization": "Bearer " + TOKEN})
            r = first.getresponse()
            r.read()
            self.assertEqual(r.status, 200)
            second = http.client.HTTPConnection(url.hostname, url.port, timeout=5)
            self.addCleanup(second.close)
            second.request("POST", "/_shim/sweep")
            r = second.getresponse()
            r.read()
            self.assertEqual(r.status, 200)

    def test_cloudfront_target(self):
        with tempfile.TemporaryDirectory() as d:
            url, state = self.start(d, "--cloudfront")
            with open(state) as f:
                self.assertEqual(json.load(f), {"ipv4": [], "ipv6": [], "cloudfront_ipv4": [], "cloudfront_ipv6": []})
            c = http.client.HTTPConnection(url.hostname, url.port, timeout=5)
            self.addCleanup(c.close)
            far = 4_000_000_000  # the shim runs on the real clock: valid until long after the test runs
            body = json.dumps({"objects": [indicator("192.0.2.1", 1, until=far), indicator("2001:db8::1", 2, until=far)]})
            c.request("POST", OBJECTS, body=body, headers={"Authorization": "Bearer " + TOKEN,
                                                           "Content-Type": app.TAXII, "Accept": app.TAXII})
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, 202)
            with open(state) as f:
                self.assertEqual(json.load(f), {"ipv4": ["192.0.2.1/32"], "ipv6": ["2001:db8::1/128"],
                                                "cloudfront_ipv4": ["192.0.2.1/32"],
                                                "cloudfront_ipv6": ["2001:db8::1/128"]})


if __name__ == "__main__":
    unittest.main()
