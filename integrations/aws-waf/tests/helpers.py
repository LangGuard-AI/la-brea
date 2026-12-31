"""Shared test setup: the receiver with fakes, a clock, and builders of events and indicators."""

import base64
import json
import logging
import os
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "local"))

import app  # noqa: E402
from fakes import FakeDynamo, FakeSecrets, FakeWAF  # noqa: E402

app.log.addHandler(logging.NullHandler())  # failed IP sets are logged as errors: keep the test output clean
TOKEN = "T0kenForTests0123456789abcdefghijklmnopqrstuvwx"  # 48 characters, as the template makes
ACCOUNT = "111122223333"  # the documentation account
V4 = f"arn:aws:wafv2:eu-west-1:{ACCOUNT}:regional/ipset/labrea-ipv4/v4-id"
V6 = f"arn:aws:wafv2:eu-west-1:{ACCOUNT}:regional/ipset/labrea-ipv6/v6-id"
CF4 = f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/ipset/labrea-ipv4/cf4-id"
CF6 = f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/ipset/labrea-ipv6/cf6-id"
SETS = {V4: "IPV4", V6: "IPV6"}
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
    """A receiver wired to fakes. Sleeps are recorded, not slept. sets: {IP set ARN: IP version}."""

    def __init__(self, sets=None, **cfg):
        sets = SETS if sets is None else sets
        settings = dict(table="t", secret=f"arn:aws:secretsmanager:eu-west-1:{ACCOUNT}:secret:x",
                        ip_sets=app.parse_ip_sets(",".join(sets)))
        settings.update(cfg)
        self.cfg = app.Config(**settings)
        self.ddb, self.waf, self.secrets = FakeDynamo(page=3), FakeWAF(sets), FakeSecrets(TOKEN)
        self.clock, self.sleeps, self.emitted = Clock(), [], []
        self.r = app.Receiver(self.cfg, self.ddb, self.waf.client, self.secrets, now=self.clock,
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
        return self.waf.addresses(V4)

    def v6(self):
        return self.waf.addresses(V6)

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
