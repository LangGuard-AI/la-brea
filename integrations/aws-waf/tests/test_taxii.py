"""The TAXII 2.1 side: what La Brea's push (internal/core/taxiipush.go) reads and sends."""

import base64
import io
import json
import logging
import unittest
from contextlib import redirect_stderr, redirect_stdout

from helpers import NOW, OBJECTS, TOKEN, Rig, app, indicator


class Routes(unittest.TestCase):
    def setUp(self):
        self.rig = Rig()

    def test_api_root(self):
        resp, doc = self.rig.request("GET", app.API_ROOT)
        self.assertEqual(resp["statusCode"], 200)
        self.assertEqual(resp["headers"]["Content-Type"], "application/taxii+json;version=2.1")
        self.assertIn("application/taxii+json;version=2.1", doc["versions"])
        self.assertEqual(doc["max_content_length"], 1048576)
        self.assertTrue(doc["title"])

    def test_root_without_trailing_slash(self):
        resp, _ = self.rig.request("GET", app.API_ROOT.rstrip("/"))
        self.assertEqual(resp["statusCode"], 200)

    def test_collection(self):
        resp, doc = self.rig.request("GET", app.COLLECTION)
        self.assertEqual(resp["statusCode"], 200)
        self.assertEqual(doc["id"], app.COLLECTION_ID)
        self.assertIs(doc["can_read"], False)
        self.assertIs(doc["can_write"], True)
        self.assertEqual(doc["media_types"], ["application/stix+json;version=2.1"])

    def test_collections_and_discovery(self):
        _, doc = self.rig.request("GET", app.API_ROOT + "collections/")
        self.assertEqual([c["id"] for c in doc["collections"]], [app.COLLECTION_ID])
        _, doc = self.rig.request("GET", "/taxii2/")
        self.assertEqual(doc["api_roots"], ["https://abc.lambda-url.us-east-1.on.aws/taxii2/labrea/"])

    def test_write_only(self):
        self.assertEqual(self.rig.request("GET", OBJECTS)[0]["statusCode"], 403)
        self.assertEqual(self.rig.request("GET", app.COLLECTION + "manifest/")[0]["statusCode"], 403)

    def test_unknown_path_and_method(self):
        self.assertEqual(self.rig.request("GET", "/taxii2/labrea/collections/other/")[0]["statusCode"], 404)
        self.assertEqual(self.rig.request("GET", "/")[0]["statusCode"], 404)
        resp, _ = self.rig.request("DELETE", app.COLLECTION)
        self.assertEqual(resp["statusCode"], 405)
        self.assertEqual(resp["headers"]["Allow"], "GET")

    def test_post_returns_a_complete_status(self):
        resp, st = self.rig.push(indicator("192.0.2.1"), {"type": "sighting", "id": "sighting--1"})
        self.assertEqual(resp["statusCode"], 202)
        self.assertEqual(resp["headers"]["Content-Type"], app.TAXII)
        self.assertEqual(st["status"], "complete")
        self.assertEqual((st["total_count"], st["success_count"], st["failure_count"], st["pending_count"]), (2, 2, 0, 0))
        self.assertEqual(st["failures"], [])
        # the status resource is readable where taxiipush.go polls it: <api root>status/<id>/
        resp, again = self.rig.request("GET", f"{app.API_ROOT}status/{st['id']}/")
        self.assertEqual(resp["statusCode"], 200)
        self.assertEqual(again, st)
        self.assertEqual(self.rig.request("GET", f"{app.API_ROOT}status/nope/")[0]["statusCode"], 404)

    def test_accept_and_content_type(self):
        for accept in ("application/taxii+json;version=2.1", "application/taxii+json; version=2.1",
                       "application/taxii+json", "*/*", "text/html, application/*"):
            self.assertEqual(self.rig.request("GET", app.API_ROOT, headers={"Accept": accept})[0]["statusCode"], 200, accept)
        for accept in ("application/taxii+json;version=2.0", "text/html"):
            self.assertEqual(self.rig.request("GET", app.API_ROOT, headers={"Accept": accept})[0]["statusCode"], 406, accept)
        resp, _ = self.rig.push(indicator("192.0.2.1"), headers={"Content-Type": "application/json"})
        self.assertEqual(resp["statusCode"], 415)
        resp, _ = self.rig.push(indicator("192.0.2.1"), headers={"Content-Type": "application/taxii+json;version=2.0"})
        self.assertEqual(resp["statusCode"], 415)
        self.assertEqual(self.rig.v4(), [])


class Auth(unittest.TestCase):
    def setUp(self):
        self.rig = Rig()

    def test_bearer_and_basic(self):
        self.assertEqual(self.rig.request("GET", app.API_ROOT, auth="bearer")[0]["statusCode"], 200)
        self.assertEqual(self.rig.request("GET", app.API_ROOT, auth="basic")[0]["statusCode"], 200)
        any_user = "Basic " + base64.b64encode(b"someone:" + TOKEN.encode()).decode()
        self.assertEqual(self.rig.request("GET", app.API_ROOT, auth=any_user)[0]["statusCode"], 200)
        self.assertEqual(self.rig.request("GET", app.API_ROOT, auth="bearer " + TOKEN)[0]["statusCode"], 200)

    def test_refused(self):
        wrong_basic = "Basic " + base64.b64encode(TOKEN.encode() + b":wrong").decode()  # the token as the user
        for auth in (None, "Bearer wrong", "Bearer " + TOKEN[:-1], "Bearer", wrong_basic, "Basic !!!", "Token " + TOKEN):
            resp, doc = self.rig.request("GET", app.API_ROOT, auth=auth)
            self.assertEqual(resp["statusCode"], 401, auth)
            self.assertIn("Bearer", resp["headers"]["WWW-Authenticate"])
            self.assertIn("Basic", resp["headers"]["WWW-Authenticate"])
            self.assertEqual(doc["http_status"], "401")
        # every route, the POST too, needs the token: nothing was stored
        resp, _ = self.rig.push(indicator("192.0.2.1"), auth="Bearer wrong")
        self.assertEqual(resp["statusCode"], 401)
        self.assertEqual(self.rig.keys(), [])
        self.assertEqual(self.rig.request("GET", "/nope/", auth=None)[0]["statusCode"], 401)

    def test_empty_secret_refuses_all(self):
        self.rig.secrets.token = ""
        self.assertEqual(self.rig.request("GET", app.API_ROOT, auth="Bearer ")[0]["statusCode"], 401)

    def test_token_cached_for_five_minutes(self):
        for _ in range(3):
            self.rig.request("GET", app.API_ROOT)
        self.assertEqual(self.rig.secrets.calls, 1)
        self.rig.clock.t += 299
        self.rig.request("GET", app.API_ROOT)
        self.assertEqual(self.rig.secrets.calls, 1)
        self.rig.clock.t += 1
        self.rig.secrets.token = "rotated"
        self.assertEqual(self.rig.request("GET", app.API_ROOT)[0]["statusCode"], 401)
        self.assertEqual(self.rig.secrets.calls, 2)
        self.assertEqual(self.rig.request("GET", app.API_ROOT, auth="Bearer rotated")[0]["statusCode"], 200)

    def test_never_logs_the_token(self):
        out, err = io.StringIO(), io.StringIO()
        handler = logging.StreamHandler(err)
        app.log.addHandler(handler)
        try:
            with redirect_stdout(out), redirect_stderr(err):
                self.rig.push(indicator("192.0.2.1"), auth="bearer")
                self.rig.push(indicator("192.0.2.2", 2), auth="basic")
                self.rig.request("GET", app.API_ROOT, auth="Bearer wrong")
                self.rig.r.handle({"sweep": True})
        finally:
            app.log.removeHandler(handler)
        text = out.getvalue() + err.getvalue() + "\n".join(self.rig.emitted)
        self.assertIn("192.0.2.1/32", text)  # the logs do name the addresses
        self.assertNotIn(TOKEN, text)
        self.assertNotIn(base64.b64encode(b"labrea:" + TOKEN.encode()).decode(), text)


class RequestMetric(unittest.TestCase):
    def test_each_authenticated_request_counts(self):
        """AuthenticatedRequests: a push, a status poll and La Brea's read of the collection when it
        has nothing to push. The NoRequests alarm fires when it has no data. A request without the
        token does not count."""
        rig = Rig()

        def counted():
            return [m for m in map(json.loads, rig.emitted) if "AuthenticatedRequests" in m]

        rig.request("GET", app.COLLECTION)
        m = counted()[-1]
        self.assertEqual((m["AuthenticatedRequests"], m["NamePrefix"], m["_aws"]["Timestamp"]), (1, "labrea", NOW * 1000))
        spec = m["_aws"]["CloudWatchMetrics"][0]
        self.assertEqual((spec["Namespace"], spec["Dimensions"], spec["Metrics"]),
                         (app.NAMESPACE, [["NamePrefix"]], [{"Name": "AuthenticatedRequests", "Unit": "Count"}]))
        _, st = rig.push(indicator("192.0.2.1"), auth="basic")
        rig.request("GET", app.API_ROOT + "status/" + st["id"] + "/")
        rig.request("GET", app.COLLECTION, auth="Bearer wrong")
        rig.request("GET", app.COLLECTION, auth=None)
        self.assertEqual(len(counted()), 3)
        rig.r.handle({"sweep": True})  # the schedule, not La Brea
        self.assertEqual(len(counted()), 3)


class Bodies(unittest.TestCase):
    def setUp(self):
        self.rig = Rig()

    def test_base64_body(self):
        resp, st = self.rig.push(indicator("192.0.2.1"), b64=True)
        self.assertEqual(resp["statusCode"], 202)
        self.assertEqual(st["success_count"], 1)
        self.assertEqual(self.rig.v4(), ["192.0.2.1/32"])

    def test_bad_base64(self):
        resp, _ = self.rig.request("POST", OBJECTS, raw="{}", headers={})
        self.assertEqual(resp["statusCode"], 202)
        event = {"rawPath": OBJECTS, "headers": {"authorization": "Bearer " + TOKEN, "content-type": app.TAXII},
                 "requestContext": {"http": {"method": "POST"}}, "body": "not base64!", "isBase64Encoded": True}
        self.assertEqual(self.rig.r.handle(event)["statusCode"], 400)

    def test_too_large(self):
        big = json.dumps({"objects": [indicator("192.0.2.1")], "pad": "x" * app.MAX_CONTENT})
        resp, doc = self.rig.request("POST", OBJECTS, raw=big)
        self.assertEqual(resp["statusCode"], 413)  # taxiipush.go halves its request size on 413
        self.assertEqual(doc["http_status"], "413")
        resp, _ = self.rig.request("POST", OBJECTS, raw=big, b64=True)
        self.assertEqual(resp["statusCode"], 413)
        self.assertEqual(self.rig.keys(), [])
        just = '{"objects":[]}'
        just += " " * (app.MAX_CONTENT - len(just))
        self.assertEqual(self.rig.request("POST", OBJECTS, raw=just)[0]["statusCode"], 202)

    def test_envelope_errors(self):
        for raw in ("not json", "[1, 2]", '{"objects": {}}', '"x"'):
            resp, doc = self.rig.request("POST", OBJECTS, raw=raw)
            self.assertEqual(resp["statusCode"], 400, raw)
            self.assertEqual(doc["http_status"], "400")
        resp, st = self.rig.request("POST", OBJECTS, raw="{}")
        self.assertEqual((resp["statusCode"], st["total_count"]), (202, 0))

    def test_per_object_failures(self):
        bad_mod = indicator("192.0.2.2", 2, modified="yesterday")
        bad_conf = indicator("192.0.2.3", 3, conf="high")
        bad_until = indicator("192.0.2.4", 4, valid_until="soon")
        resp, st = self.rig.push(indicator("192.0.2.1"), "not an object", {"type": "indicator"}, bad_mod, bad_conf, bad_until)
        self.assertEqual(resp["statusCode"], 202)
        self.assertEqual((st["total_count"], st["success_count"], st["failure_count"]), (6, 1, 5))
        self.assertEqual(len(st["failures"]), 5)
        ids = {f["id"] for f in st["failures"]}
        self.assertTrue({bad_mod["id"], bad_conf["id"], bad_until["id"]} <= ids)
        for f in st["failures"]:
            self.assertIn("message", f)
            self.assertIn("version", f)
        self.assertEqual(self.rig.v4(), ["192.0.2.1/32"])

    def test_unknown_event(self):
        with self.assertRaises(ValueError):
            self.rig.r.handle({"sweep": "yes"})


if __name__ == "__main__":
    unittest.main()
