"""local/shim.py as a process: it serves a second client while the first keeps its connection."""

import http.client
import os
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit

from helpers import ROOT, TOKEN


class Shim(unittest.TestCase):
    def test_second_client(self):
        # La Brea's push keeps its HTTP/1.1 connection open between requests. A curl of
        # /_shim/sweep, or a second La Brea, must not wait until that connection closes.
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.Popen([sys.executable, os.path.join(ROOT, "local", "shim.py"), "--port", "0", "--token", TOKEN,
                                  "--state", os.path.join(d, "state.json")],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            self.addCleanup(p.wait)
            self.addCleanup(p.kill)
            line = p.stdout.readline()
            self.assertTrue(line.startswith("ready "), line)
            url = urlsplit(line.split()[1])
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


if __name__ == "__main__":
    unittest.main()
