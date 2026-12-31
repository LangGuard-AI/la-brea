"""Receive La Brea's threat feed over TAXII 2.1 and keep AWS WAF IP sets up to date.

La Brea pushes new and changed STIX objects every minute to the collection this function serves
(its -feed-push-url). Only indicators whose pattern is one IPv4 or IPv6 address are kept: in
DynamoDB, the newest version per (address, indicator id). After each POST that holds address
indicators, and on every sweep (EventBridge, every 15 minutes), the IP sets are rebuilt from the
whole table.

The IP sets are the ARNs in IP_SET_ARNS: one IPv4 and one IPv6 set for each blocking target (a WAF
scope in a region), for example a regional target in this stack's region and a CloudFront target
in us-east-1. Each set gets the list of its IP version (GetIPSet tells it).

By default only adversaries La Brea saw come in through a lure are blocked: their address
indicators carry x_labrea_lure. BLOCK_WHICH=all blocks every address indicator.

Each authenticated request counts in the AuthenticatedRequests metric: the pushes, and the read of
the collection that La Brea makes at least every 15 minutes when it has nothing to push. An alarm
fires when the metric has no data for a time (La Brea stopped, or cannot reach this function).

Standard library and boto3 only. boto3 is imported when the first event arrives (from_env), so
the tests and the local shim run without it.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import ipaddress
import json
import logging
import math
import os
import random
import re
import time
import uuid
from collections import Counter, OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timezone

TAXII = "application/taxii+json;version=2.1"
STIX = "application/stix+json;version=2.1"
API_ROOT = "/taxii2/labrea/"
COLLECTION_ID = "4b0e6c2a-9d3f-4e7a-8c1b-5f2d7a9e3c60"  # fixed: it is in the operator's -feed-push-url
COLLECTION = f"{API_ROOT}collections/{COLLECTION_ID}/"
MAX_CONTENT = 1048576  # max_content_length: bytes per request
TOKEN_TTL = 300  # seconds the token from Secrets Manager stays cached
LOCK_RETRIES = 5  # WAF lock conflicts tried again, each from a fresh scan
THROTTLE_TRIES = 6  # tries of one AWS call while AWS throttles it
WRITERS = 8  # parallel DynamoDB writes per POST
STATUSES = 64  # status resources kept for GET .../status/<id>/
LOG_CHUNK = 500  # addresses per log line
DAY = 86400
NAMESPACE = "LaBrea/WAF"
TITLE = "La Brea feed receiver for AWS WAF"
CHALLENGE = 'Bearer realm="labrea", Basic realm="labrea"'

API_ROOT_DOC = {
    "title": TITLE,
    "description": "Receives the La Brea feed and keeps the AWS WAF IP sets of this stack up to date.",
    "versions": [TAXII],
    "max_content_length": MAX_CONTENT,
}
COLLECTION_DOC = {
    "id": COLLECTION_ID,
    "title": "La Brea feed",
    "description": "Write only. Address indicators go to the AWS WAF IP sets of this stack.",
    "can_read": False,
    "can_write": True,
    "media_types": [STIX],
}

# AWS error codes that mean "try again later".
THROTTLED = {
    "ThrottlingException", "Throttling", "TooManyRequestsException", "RequestLimitExceeded",
    "ProvisionedThroughputExceededException", "InternalServerError", "ServiceUnavailable",
    "WAFUnavailableEntityException", "WAFInternalErrorException",
}

log = logging.getLogger("labrea-waf")
log.setLevel(logging.INFO)


# ---- settings ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class SetRef:
    """One WAF IP set, from its ARN."""

    arn: str
    scope: str  # REGIONAL or CLOUDFRONT
    region: str  # the region of its WAF endpoint (us-east-1 for CLOUDFRONT)
    name: str
    id: str

    def __str__(self):
        return f"{self.name} ({self.scope} {self.region})"


_IPSET_ARN = re.compile(r"^arn:aws[a-zA-Z-]*:wafv2:([a-z0-9-]+):[0-9]{12}:(regional|global)/ipset/([^/]+)/([^/]+)$")


def parse_ip_set(arn):
    """The SetRef of an IP set ARN. ":global/ipset/" is the CLOUDFRONT scope, whose resources AWS WAF
    keeps in us-east-1 (the region in the ARN). ":regional/ipset/" is REGIONAL in the ARN's region.
    ValueError for anything else."""
    m = _IPSET_ARN.match(arn.strip()) if isinstance(arn, str) else None
    if not m:
        raise ValueError(f"{arn!r} is not the ARN of a WAF IP set")
    region, scope, name, sid = m.groups()
    return SetRef(arn.strip(), "CLOUDFRONT" if scope == "global" else "REGIONAL", region, name, sid)


def parse_ip_sets(text):
    """The SetRefs of a comma-separated list of IP set ARNs, without duplicates, in order."""
    refs = {}
    for part in text.split(","):
        if part.strip():
            ref = parse_ip_set(part)
            refs.setdefault(ref.arn, ref)
    return tuple(refs.values())


@dataclass(frozen=True)
class Config:
    table: str
    secret: str
    ip_sets: tuple  # SetRef: every IP set the function writes
    block: str = "lured"  # lured or all
    min_confidence: int = 60
    allow: tuple = ()  # ip_network: never blocked
    max_addresses: int = 10000  # per IP set
    prefix: str = "labrea"

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        cfg = cls(
            table=env["TABLE_NAME"],
            secret=env["TOKEN_SECRET_ARN"],
            ip_sets=parse_ip_sets(env["IP_SET_ARNS"]),
            block=env.get("BLOCK_WHICH", "lured"),
            min_confidence=int(env.get("MIN_CONFIDENCE", "60")),
            allow=parse_allow(env.get("ALLOW_LIST", "")),
            max_addresses=int(env.get("MAX_ADDRESSES", "10000")),
            prefix=env.get("NAME_PREFIX", "labrea"),
        )
        if not cfg.ip_sets:
            raise ValueError("IP_SET_ARNS is empty: want one or more WAF IP set ARNs")
        if cfg.block not in ("lured", "all"):
            raise ValueError(f"BLOCK_WHICH={cfg.block!r}: want lured or all")
        if not 0 <= cfg.min_confidence <= 100:
            raise ValueError(f"MIN_CONFIDENCE={cfg.min_confidence}: want 0 to 100")
        if not 1 <= cfg.max_addresses <= 10000:
            raise ValueError(f"MAX_ADDRESSES={cfg.max_addresses}: want 1 to 10000")
        return cfg


def parse_allow(text):
    """The networks of a comma-separated list of CIDRs or addresses. A bad entry raises ValueError."""
    return tuple(ipaddress.ip_network(p.strip(), strict=False) for p in text.split(",") if p.strip())


# ---- pure functions: STIX to records, records to IP sets --------------------------------------


@dataclass(frozen=True)
class Record:
    """One indicator version for one address, as the table keeps it."""

    address: str  # normalized
    id: str  # the indicator's STIX ID
    modified: str  # normalized STIX timestamp: compares as text
    confidence: int | None = None
    valid_until: int | None = None  # epoch seconds
    lure: tuple = ()  # x_labrea_lure
    reason: str = ""  # why this version deletes the record ("revoked", "expired", ...); empty: it is stored

    @property
    def eligible(self):
        return not self.reason


_PATTERN = re.compile(r"^\[\s*(ipv4-addr|ipv6-addr):value\s*=\s*'([^'\\]+)'\s*\]$")
_TIME = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?Z$")


def parse_address(pattern):
    """The address of a pattern that is one comparison of an ipv4-addr or ipv6-addr value,
    normalized (an IPv4-mapped IPv6 address becomes IPv4). None for any other pattern: networks
    (CIDRs), zoned addresses, AND, OR, other object types."""
    m = _PATTERN.match(pattern) if isinstance(pattern, str) else None
    if not m or "/" in m.group(2) or "%" in m.group(2):
        return None
    try:
        addr = ipaddress.ip_address(m.group(2))
    except ValueError:
        return None
    if addr.version != (4 if m.group(1) == "ipv4-addr" else 6):
        return None
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return str(addr)


def parse_time(text):
    """A STIX timestamp (UTC, any number of fraction digits) as a datetime, or None."""
    m = _TIME.match(text) if isinstance(text, str) else None
    if not m:
        return None
    micro = int((m.group(7) or "").ljust(6, "0")[:6])
    try:
        return datetime(*map(int, m.groups()[:6]), micro, tzinfo=timezone.utc)
    except ValueError:
        return None


def stamp(when):
    """A timestamp with six fraction digits, so that two of them compare as text."""
    return when.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def blocks(rec, cfg, now):
    """Whether a record blocks its address under cfg at time now. Checked again at each sync,
    as the stack's settings may have changed since the record was stored."""
    return not refusal(rec, cfg, now)


def refusal(rec, cfg, now):
    """Why a record does not block its address under cfg at time now: "expired", "no confidence",
    "low confidence" or "no lure". Empty when it blocks."""
    if rec.valid_until is not None and rec.valid_until <= now:
        return "expired"
    if rec.confidence is None:
        if cfg.min_confidence > 0:
            return "no confidence"
    elif rec.confidence < cfg.min_confidence:
        return "low confidence"
    if cfg.block != "all" and not rec.lure:
        return "no lure"
    return ""


def read_indicator(obj, cfg, now):
    """The record an indicator version makes. None when it is not about one address (ignored).
    ValueError when it is malformed."""
    if obj.get("pattern_type", "stix") != "stix":
        return None
    address = parse_address(obj.get("pattern"))
    if address is None:
        return None
    modified = parse_time(obj.get("modified"))
    if modified is None:
        raise ValueError("modified is missing or not a STIX timestamp")
    conf = obj.get("confidence")
    if conf is not None and (type(conf) is not int or not 0 <= conf <= 100):
        raise ValueError("confidence is not an integer from 0 to 100")
    until = None
    if obj.get("valid_until") is not None:
        t = parse_time(obj["valid_until"])
        if t is None:
            raise ValueError("valid_until is not a STIX timestamp")
        until = int(t.timestamp())
    lure = obj.get("x_labrea_lure")
    lure = tuple(sorted({x for x in lure if isinstance(x, str) and x})) if isinstance(lure, list) else ()
    rec = Record(address, obj["id"], stamp(modified), conf, until, lure)
    return replace(rec, reason="revoked" if obj.get("revoked") is True else refusal(rec, cfg, now))


def read_envelope(objects, cfg, now):
    """The records of the envelope's address indicators, the newest version per (address, id),
    and TAXII status details of the objects that failed. Other objects are accepted and ignored."""
    newest, failures = {}, []
    for obj in objects:
        if not isinstance(obj, dict) or not isinstance(obj.get("id"), str):
            oid = obj.get("id") if isinstance(obj, dict) else None
            failures.append({"id": str(oid or ""), "version": "", "message": "not a STIX object: no id"})
            continue
        if obj.get("type") != "indicator":
            continue
        try:
            rec = read_indicator(obj, cfg, now)
        except ValueError as e:
            failures.append({"id": obj["id"], "version": str(obj.get("modified", "")), "message": str(e)})
            continue
        if rec is None:
            continue
        key = (rec.address, rec.id)
        if key not in newest or newest[key].modified <= rec.modified:
            newest[key] = rec
    return list(newest.values()), failures


def rank(records, cfg, now):
    """Per family, the addresses to block, each with its rank: (highest confidence, latest
    valid_until) over its records that block under cfg. None inside cfg.allow."""
    out = {"ipv4": {}, "ipv6": {}}
    for rec in records:
        if not blocks(rec, cfg, now):
            continue
        try:
            addr = ipaddress.ip_address(rec.address)
        except ValueError:
            continue
        if any(addr in net for net in cfg.allow):
            continue
        fam = out["ipv4" if addr.version == 4 else "ipv6"]
        conf = rec.confidence if rec.confidence is not None else 0
        until = rec.valid_until if rec.valid_until is not None else math.inf
        c0, u0 = fam.get(rec.address, (-1, -math.inf))
        fam[rec.address] = (max(c0, conf), max(u0, until))
    return out


def cap(ranked, limit):
    """The CIDRs of the best limit addresses (highest confidence, then latest valid_until), and how
    many were left out."""
    order = sorted(ranked, key=lambda a: (-ranked[a][0], -ranked[a][1], a))
    return {cidr(a) for a in order[:limit]}, max(0, len(order) - limit)


def cidr(address):
    return address + ("/128" if ":" in address else "/32")


def norm_cidr(text):
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return text


def media(value):
    """A media type and its parameters, lower case."""
    kind, *params = value.split(";")
    p = {}
    for x in params:
        k, _, v = x.partition("=")
        p[k.strip().lower()] = v.strip().strip('"').lower()
    return kind.strip().lower(), p


def is_taxii(value):
    kind, p = media(value or "")
    return kind == "application/taxii+json" and p.get("version", "2.1") == "2.1"


def acceptable(accept):
    """Whether an Accept header takes TAXII 2.1 JSON."""
    if not accept:
        return True
    return any(media(r)[0] in ("*/*", "application/*") or is_taxii(r) for r in accept.split(","))


def taxii_time(epoch):
    return stamp(datetime.fromtimestamp(epoch, timezone.utc))


def respond(status, doc=None, headers=None):
    h = {"Content-Type": TAXII}
    h.update(headers or {})
    return {"statusCode": status, "headers": h, "body": "" if doc is None else json.dumps(doc), "isBase64Encoded": False}


def error(status, title, description="", headers=None):
    doc = {"title": title, "http_status": str(status)}
    if description:
        doc["description"] = description
    return respond(status, doc, headers)


# ---- AWS calls ----------------------------------------------------------------------------------


def error_code(exc):
    """The AWS error code of a botocore ClientError (or of a fake with the same shape)."""
    return ((getattr(exc, "response", None) or {}).get("Error") or {}).get("Code", "")


def retry(fn, sleep, **kw):
    """fn(**kw), tried again with backoff and jitter while AWS throttles it."""
    for n in range(THROTTLE_TRIES):
        try:
            return fn(**kw)
        except Exception as e:
            if error_code(e) not in THROTTLED or n == THROTTLE_TRIES - 1:
                raise
            sleep(min(8.0, 0.2 * 2**n) * random.uniform(0.5, 1.0))


def to_item(rec):
    item = {
        "pk": {"S": rec.address},
        "sk": {"S": rec.id},
        "modified": {"S": rec.modified},
        "revoked": {"BOOL": False},
        "lure": {"L": [{"S": x} for x in rec.lure]},
    }
    if rec.confidence is not None:
        item["confidence"] = {"N": str(rec.confidence)}
    if rec.valid_until is not None:
        item["valid_until"] = {"N": str(rec.valid_until)}
        item["expires"] = {"N": str(rec.valid_until + DAY)}  # DynamoDB TTL, a day after the sweep's
    return item


def from_item(item):
    def num(k):
        return int(item[k]["N"]) if k in item else None

    lure = tuple(x["S"] for x in item.get("lure", {}).get("L", []) if "S" in x)
    return Record(item["pk"]["S"], item["sk"]["S"], item["modified"]["S"], num("confidence"), num("valid_until"), lure)


class Store:
    """The DynamoDB table: key pk (address) and sk (indicator id)."""

    NEWER = "attribute_not_exists(pk) OR #mod <= :m"  # the table holds no newer version
    SAME = "#mod = :m"  # the table holds this version
    NAMES = {"#mod": "modified"}

    def __init__(self, ddb, table, sleep):
        self.ddb, self.table, self.sleep = ddb, table, sleep

    def apply(self, rec):
        """Store or delete one version unless the table holds a newer one. Returns "added" (no
        version was stored), "updated" (an older version was stored), "removed" (this version
        deleted a stored one), "filtered" (this version deletes the record, but none was stored)
        or "unchanged" (the table holds this version or a newer one)."""
        args = {
            "TableName": self.table,
            "ConditionExpression": self.NEWER,
            "ExpressionAttributeNames": self.NAMES,
            "ExpressionAttributeValues": {":m": {"S": rec.modified}},
            "ReturnValues": "ALL_OLD",
        }
        try:
            if rec.eligible:
                old = retry(self.ddb.put_item, self.sleep, Item=to_item(rec), **args).get("Attributes")
                if not old:
                    return "added"
                return "unchanged" if old.get("modified", {}).get("S") == rec.modified else "updated"
            key = {"pk": {"S": rec.address}, "sk": {"S": rec.id}}
            old = retry(self.ddb.delete_item, self.sleep, Key=key, **args).get("Attributes")
            return "removed" if old else "filtered"
        except Exception as e:
            if error_code(e) == "ConditionalCheckFailedException":
                return "unchanged"  # a newer version is stored
            raise

    def scan(self):
        """Every record: a consistent scan, all pages."""
        out, start = [], None
        while True:
            kw = {"TableName": self.table, "ConsistentRead": True}
            if start:
                kw["ExclusiveStartKey"] = start
            page = retry(self.ddb.scan, self.sleep, **kw)
            out += [from_item(i) for i in page.get("Items", [])]
            start = page.get("LastEvaluatedKey")
            if not start:
                return out

    def forget(self, rec):
        """Delete an expired record, unless a newer version replaced it since the scan."""
        try:
            retry(
                self.ddb.delete_item,
                self.sleep,
                TableName=self.table,
                Key={"pk": {"S": rec.address}, "sk": {"S": rec.id}},
                ConditionExpression=self.SAME,
                ExpressionAttributeNames=self.NAMES,
                ExpressionAttributeValues={":m": {"S": rec.modified}},
            )
        except Exception as e:
            if error_code(e) != "ConditionalCheckFailedException":
                raise


class IPSets:
    """The WAF IP sets of every blocking target, in any scope and region. This function owns their
    address lists. waf(region) gives the wafv2 client of a region."""

    FAMILIES = {"IPV4": "ipv4", "IPV6": "ipv6"}  # IPAddressVersion: the family it holds

    def __init__(self, waf, refs, sleep):
        self.waf, self.refs, self.sleep = waf, refs, sleep
        self.families = {}  # ARN -> "ipv4" or "ipv6", from GetIPSet; a set's version never changes

    def read(self, ref):
        """The IP set as GetIPSet gives it, with its lock token. Learns its family."""
        got = retry(self.waf(ref.region).get_ip_set, self.sleep, Name=ref.name, Scope=ref.scope, Id=ref.id)
        version = got["IPSet"].get("IPAddressVersion")
        if version not in self.FAMILIES:
            raise ValueError(f"IP set {ref}: IPAddressVersion is {version!r}, want IPV4 or IPV6")
        self.families[ref.arn] = self.FAMILIES[version]
        return got

    def family(self, ref):
        return self.families[ref.arn]

    def write(self, ref, got, want):
        """Make the IP set hold want (CIDRs), with the lock token of got (an earlier read). Returns
        (added, removed), or None when it held them already. A WAFOptimisticLockException (another
        writer changed the set since that read) goes to the caller."""
        have = {norm_cidr(a) for a in got["IPSet"].get("Addresses", [])}
        if have == want:
            return None
        kw = {"Name": ref.name, "Scope": ref.scope, "Id": ref.id, "Addresses": sorted(want), "LockToken": got["LockToken"]}
        if got["IPSet"].get("Description"):
            kw["Description"] = got["IPSet"]["Description"]  # UpdateIPSet replaces it: keep it
        retry(self.waf(ref.region).update_ip_set, self.sleep, **kw)
        return sorted(want - have), sorted(have - want)


def regional_clients(make):
    """waf(region) for IPSets: make(region) once per region, then the same client."""
    clients = {}

    def waf(region):
        if region not in clients:
            clients[region] = make(region)
        return clients[region]

    return waf


# ---- the receiver -----------------------------------------------------------------------------


class Receiver:
    """The TAXII 2.1 collection, the store and the WAF sync, with the AWS clients injected.
    waf(region) gives the wafv2 client of a region."""

    def __init__(self, cfg, ddb, waf, secrets, now=time.time, sleep=time.sleep, emit=print):
        self.cfg, self.secrets, self.now, self.sleep, self.emit = cfg, secrets, now, sleep, emit
        self.store = Store(ddb, cfg.table, sleep)
        self.ipsets = IPSets(waf, cfg.ip_sets, sleep)
        self._token, self._token_at = None, 0.0
        self.statuses = OrderedDict()

    @classmethod
    def from_env(cls):
        import boto3  # in the Lambda runtime
        from botocore.config import Config as BotoConfig

        conf = BotoConfig(retries={"mode": "standard", "max_attempts": 3}, connect_timeout=5, read_timeout=20)
        return cls(
            Config.from_env(),
            boto3.client("dynamodb", config=conf),
            regional_clients(lambda region: boto3.client("wafv2", region_name=region, config=conf)),
            boto3.client("secretsmanager", config=conf),
        )

    def handle(self, event):
        if isinstance(event, dict) and isinstance(event.get("requestContext"), dict):
            return self.http(event)
        if isinstance(event, dict) and event.get("sweep") is True:
            return self.sync("sweep")
        raise ValueError('unknown event: want a function URL request or {"sweep": true}')

    # -- auth

    def token(self):
        if self._token is None or self.now() - self._token_at >= TOKEN_TTL:
            got = retry(self.secrets.get_secret_value, self.sleep, SecretId=self.cfg.secret)
            self._token, self._token_at = got["SecretString"].strip(), self.now()
        return self._token

    def authorized(self, header):
        """A Bearer token, or HTTP Basic with the token as the password (any user name)."""
        scheme, _, cred = (header or "").strip().partition(" ")
        cred = cred.strip()
        if scheme.lower() == "bearer":
            given = cred
        elif scheme.lower() == "basic":
            try:
                given = base64.b64decode(cred, validate=True).decode("utf-8").partition(":")[2]
            except (binascii.Error, ValueError):
                return False
        else:
            return False
        want = self.token()
        return bool(want) and hmac.compare_digest(given.encode("utf-8"), want.encode("utf-8"))

    # -- TAXII

    def http(self, event):
        ctx = event["requestContext"]
        headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        method = (ctx.get("http") or {}).get("method", "GET").upper()
        path = event.get("rawPath") or "/"
        if not path.endswith("/"):
            path += "/"
        if not self.authorized(headers.get("authorization")):
            return error(401, "Unauthorized", "Send the token as a Bearer token, or as the HTTP Basic password.",
                         {"WWW-Authenticate": CHALLENGE})
        self.emf(AuthenticatedRequests=1)  # La Brea is there: the NoRequests alarm watches this metric
        if not acceptable(headers.get("accept")):
            return error(406, "Not Acceptable", f"This server answers in {TAXII}.")

        base = f"{headers.get('x-forwarded-proto', 'https')}://{headers.get('host') or ctx.get('domainName', '')}"

        def no_read():
            return error(403, "Forbidden", "This collection is write only.")

        routes = {
            "/taxii2/": {"GET": lambda: respond(200, {"title": TITLE, "default": base + API_ROOT, "api_roots": [base + API_ROOT]})},
            API_ROOT: {"GET": lambda: respond(200, API_ROOT_DOC)},
            API_ROOT + "collections/": {"GET": lambda: respond(200, {"collections": [COLLECTION_DOC]})},
            COLLECTION: {"GET": lambda: respond(200, COLLECTION_DOC)},
            COLLECTION + "objects/": {"POST": lambda: self.add(event, headers), "GET": no_read},
            COLLECTION + "manifest/": {"GET": no_read},
        }
        sid = path[len(API_ROOT + "status/"):-1] if path.startswith(API_ROOT + "status/") else ""
        if sid and "/" not in sid:
            routes[path] = {"GET": lambda: self.status(sid)}
        if path not in routes:
            return error(404, "Not Found")
        if method not in routes[path]:
            return error(405, "Method Not Allowed", headers={"Allow": ", ".join(routes[path])})
        return routes[path][method]()

    def status(self, sid):
        st = self.statuses.get(sid)
        return respond(200, st) if st else error(404, "Not Found", "No such status resource (it may have expired).")

    def add(self, event, headers):
        """POST .../objects/: store the envelope's address indicators, then sync when it held any."""
        if not is_taxii(headers.get("content-type")):
            return error(415, "Unsupported Media Type", f"Send the envelope as {TAXII}.")
        body = event.get("body") or ""
        try:
            raw = base64.b64decode(body, validate=True) if event.get("isBase64Encoded") else body.encode("utf-8")
        except (binascii.Error, ValueError):
            return error(400, "Bad Request", "The body is not valid base64.")
        if len(raw) > MAX_CONTENT:
            return error(413, "Request Entity Too Large", f"The limit is {MAX_CONTENT} bytes (max_content_length).")
        try:
            env = json.loads(raw)
        except ValueError:
            return error(400, "Bad Request", "The body is not JSON.")
        objects = env.get("objects", []) if isinstance(env, dict) else None
        if not isinstance(objects, list):
            return error(400, "Bad Request", 'The body is not a TAXII envelope: want {"objects": [...]}.')

        now = self.now()
        records, failures = read_envelope(objects, self.cfg, now)
        results = []
        if records:
            with ThreadPoolExecutor(min(WRITERS, len(records))) as pool:
                results = list(pool.map(self.store.apply, records))
        did = Counter(results)
        why = Counter(rec.reason for rec, res in zip(records, results) if res == "filtered")
        reasons = " (" + ", ".join(f"{n} {r}" for r, n in sorted(why.items())) + ")" if why else ""
        log.info("POST: %d objects, %d address indicators: %d added, %d updated, %d removed, %d unchanged, "
                 "%d filtered%s; %d failed", len(objects), len(records), did["added"], did["updated"],
                 did["removed"], did["unchanged"], did["filtered"], reasons, len(failures))
        if records:
            # Every time, not only when this POST changed the table: when the sync after an
            # earlier POST failed (its records stored, the answer a 5xx), La Brea sends the same
            # envelope again, which changes nothing in the table. The sync writes an IP set only
            # when it differs. The POST fails only when every IP set failed: a 5xx makes La Brea
            # back off, which would delay the targets that work.
            self.sync("post", partial_ok=True)

        st = {
            "id": str(uuid.uuid4()),
            "status": "complete",
            "request_timestamp": taxii_time(now),
            "total_count": len(objects),
            "success_count": len(objects) - len(failures),
            "failure_count": len(failures),
            "failures": failures,
            "pending_count": 0,
        }
        self.statuses[st["id"]] = st
        while len(self.statuses) > STATUSES:
            self.statuses.popitem(last=False)
        return respond(202, st)

    # -- WAF sync

    def sync(self, why, partial_ok=False):
        """Rebuild every IP set from a consistent scan of the table, deleting expired records.

        The IP sets, with their lock tokens, are read BEFORE the scan. Another run that writes a
        set after that read (a POST that stored an address after our scan began) makes our
        UpdateIPSet fail with WAFOptimisticLockException, so a plan from a scan older than its
        write is never written. On that conflict, start again from the read for the sets that
        conflicted: the sets are always recomputed from the whole table, so concurrent runs agree.

        A set that fails otherwise (it was deleted, access is denied, AWS throttles past every
        try) does not stop the others. The SetFailures metric counts the sets that failed, and
        has its own alarm. When one failed, the run raises after the others are written, so that
        the Errors alarm fires too; with partial_ok (a POST), only when every set failed. The
        next POST or sweep tries a failed set again: it always rebuilds from the whole table."""
        pending, failed, expired_total = list(self.ipsets.refs), {}, 0
        for attempt in range(LOCK_RETRIES + 1):
            got = {}
            for ref in pending:
                try:
                    got[ref.arn] = self.ipsets.read(ref)
                except Exception as e:
                    failed[ref.arn] = self.set_failed(ref, "read", e)
            now = self.now()
            records = self.store.scan()
            expired = [r for r in records if r.valid_until is not None and r.valid_until <= now]
            for rec in expired:
                self.store.forget(rec)
            expired_total += len(expired)
            ranked = rank(records, self.cfg, now)
            plan = {fam: cap(ranked[fam], self.cfg.max_addresses) for fam in ("ipv4", "ipv6")}
            conflicts = []
            for ref in pending:
                if ref.arn not in got:
                    continue
                fam = self.ipsets.family(ref)
                try:
                    change = self.ipsets.write(ref, got[ref.arn], plan[fam][0])
                except Exception as e:
                    if error_code(e) == "WAFOptimisticLockException" and attempt < LOCK_RETRIES:
                        conflicts.append(ref)
                    else:
                        failed[ref.arn] = self.set_failed(ref, "write", e)
                    continue
                if change:
                    self.log_addresses(ref, fam, "added", change[0])
                    self.log_addresses(ref, fam, "removed", change[1])
            if not conflicts:
                break
            log.info("WAF lock conflict on %s: reading them and the table again", ", ".join(map(str, conflicts)))
            self.sleep(random.uniform(0.1, 0.5) * 2**attempt)
            pending = conflicts
        blocked4, blocked6 = len(plan["ipv4"][0]), len(plan["ipv6"][0])
        dropped = plan["ipv4"][1] + plan["ipv6"][1]
        log.info("%s sync: %d IPv4 and %d IPv6 addresses blocked, %d dropped by the cap, %d expired records deleted, "
                 "%d of %d IP sets failed", why, blocked4, blocked6, dropped, expired_total, len(failed),
                 len(self.ipsets.refs))
        self.metrics(blocked4, blocked6, dropped, len(failed))
        if failed and not (partial_ok and len(failed) < len(self.ipsets.refs)):
            raise next(iter(failed.values()))
        return {"blocked4": blocked4, "blocked6": blocked6, "dropped": dropped, "expired": expired_total}

    @staticmethod
    def set_failed(ref, what, exc):
        log.error("IP set %s: %s failed: %s", ref, what, exc)
        return exc

    @staticmethod
    def log_addresses(ref, family, what, addresses):
        for i in range(0, len(addresses), LOG_CHUNK):
            log.info("%s set %s %s: %s", family, ref, what, " ".join(addresses[i:i + LOG_CHUNK]))

    def metrics(self, blocked4, blocked6, dropped, set_failures=0):
        self.emf(DroppedByCap=dropped, Blocked4=blocked4, Blocked6=blocked6, SetFailures=set_failures)

    def emf(self, **values):
        """CloudWatch embedded metric format: one log line, no API call. Each value is a Count."""
        self.emit(json.dumps({
            "_aws": {
                "Timestamp": int(self.now() * 1000),
                "CloudWatchMetrics": [{
                    "Namespace": NAMESPACE,
                    "Dimensions": [["NamePrefix"]],
                    "Metrics": [{"Name": n, "Unit": "Count"} for n in values],
                }],
            },
            "NamePrefix": self.cfg.prefix,
            **values,
        }))


_receiver = None


def handler(event, context):
    """The Lambda entry point: a function URL request, or {"sweep": true} from the schedule."""
    global _receiver
    if _receiver is None:
        _receiver = Receiver.from_env()
    return _receiver.handle(event)
