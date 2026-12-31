"""Shared test setup: the receiver with fakes, a clock, and builders of events and indicators."""

import base64
import json
import os
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "local"))

import app  # noqa: E402
from fakes import FakeDynamo, FakeSecrets, FakeWAF  # noqa: E402

TOKEN = "T0kenForTests0123456789abcdefghijklmnopqrstuvwx"  # 48 characters, as the template makes
V4, V6 = ("labrea-ipv4", "v4-id"), ("labrea-ipv6", "v6-id")
NOW = 1_800_000_000  # 2027-01-15
DAY = 86400
OBJECTS = app.COLLECTION + "objects/"


def ts(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Clock:
    def __init__(self, t=NOW):
        self.t = float(t)

    def __call__(self):
        return self.t


class Rig:
    """A receiver wired to fakes. Sleeps are recorded, not slept."""

    def __init__(self, **cfg):
        settings = dict(table="t", secret="arn:aws:secretsmanager:us-east-1:111122223333:secret:x", scope="REGIONAL",
                        ipv4_set=V4, ipv6_set=V6)
        settings.update(cfg)
        self.cfg = app.Config(**settings)
        self.ddb, self.waf, self.secrets = FakeDynamo(page=3), FakeWAF([V4, V6]), FakeSecrets(TOKEN)
        self.clock, self.sleeps, self.emitted = Clock(), [], []
        self.r = app.Receiver(self.cfg, self.ddb, self.waf, self.secrets, now=self.clock,
                              sleep=self.sleeps.append, emit=self.emitted.append)

    def request(self, method, path, body=None, auth="bearer", b64=False, headers=None, raw=None):
        h = {"Host": "abc.lambda-url.us-east-1.on.aws", "Accept": app.TAXII, "User-Agent": "labrea-feed-push"}
        if body is not None or raw is not None:
            h["Content-Type"] = app.TAXII
        if auth == "bearer":
            h["Authorization"] = "Bearer " + TOKEN
        elif auth == "basic":
            h["Authorization"] = "Basic " + base64.b64encode(b"labrea:" + TOKEN.encode()).decode()
        elif auth:
            h["Authorization"] = auth
        h.update(headers or {})
        text = raw if raw is not None else (json.dumps(body) if body is not None else None)
        event = {"version": "2.0", "rawPath": path, "headers": {k.lower(): v for k, v in h.items()},
                 "requestContext": {"http": {"method": method, "path": path}, "domainName": h["Host"]},
                 "isBase64Encoded": False}
        if text is not None:
            if b64:
                event["body"], event["isBase64Encoded"] = base64.b64encode(text.encode()).decode(), True
            else:
                event["body"] = text
        resp = self.r.handle(event)
        doc = json.loads(resp["body"]) if resp["body"] else None
        return resp, doc

    def push(self, *objects, **kw):
        return self.request("POST", OBJECTS, {"objects": list(objects)}, **kw)

    def v4(self):
        return self.waf.addresses(*V4)

    def v6(self):
        return self.waf.addresses(*V6)

    def keys(self):
        return sorted(self.ddb.items)

    def metric(self):
        """The last EMF line emitted, parsed."""
        return json.loads(self.emitted[-1])


def indicator(addr, n=1, *, iid=None, modified=None, lure=("credential",), conf=85, until=None, revoked=False,
              kind=None, pattern=None, **extra):
    """An address indicator as La Brea's feed writes it."""
    kind = kind or ("ipv6-addr" if ":" in addr else "ipv4-addr")
    obj = {
        "type": "indicator", "spec_version": "2.1", "id": iid or f"indicator--00000000-0000-4000-8000-{n:012d}",
        "created": ts(NOW - 10 * DAY), "modified": modified or ts(NOW - DAY),
        "pattern": pattern or f"[{kind}:value = '{addr}']", "pattern_type": "stix", "pattern_version": "2.1",
        "valid_from": ts(NOW - 10 * DAY),
    }
    if revoked:
        obj["revoked"] = True
    else:
        obj["valid_until"] = ts(until if until is not None else NOW + 29 * DAY)
        if conf is not None:
            obj["confidence"] = conf
        if lure:
            obj["x_labrea_lure"] = sorted(lure)
    obj.update(extra)
    return obj
