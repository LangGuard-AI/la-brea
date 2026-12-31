"""A CloudFormation custom resource: add the La Brea feed rule group to a web ACL that already
exists, as one rule, and remove that rule again.

target.yaml makes it when WebAclArn is set. Its properties:
  WebAclArn     the web ACL: same scope, region and account as the rule group
  RuleGroupArn  the rule group of the stack
  RuleName      the name of the rule (<NamePrefix>-feed), also its CloudWatch metric name
  Priority      the priority of the rule in the web ACL

PhysicalResourceId is "<WebAclArn>|<RuleName>". A new WebAclArn or RuleName gives a new ID, and
CloudFormation then sends a Delete for the old ID, which removes the old rule. A new Priority (or a
new RuleGroupArn with the same web ACL and rule name) changes the rule in place. Delete removes only
the rule with our name that references our rule group. A Create that fails before it calls
UpdateWebACL answers with the ID "failed-create|<RequestId>": the Delete of the rollback then makes
no AWS call. A Delete for a web ACL in another scope, region or account than the rule group makes
no AWS call either: our rule cannot be in it.

UpdateWebACL replaces the whole web ACL. Each update copies every updatable field of the web ACL as
GetWebACL gives it. The list of fields comes from the botocore model of the Lambda runtime (the
input members of UpdateWebACL), so a field that AWS adds later is kept as soon as the runtime's
boto3 knows it. botocore drops every field that its model does not know when it parses an answer,
at every depth (for example a new setting of one rule's statement). So the function compares the
raw GetWebACL answer with the model, at every depth, and refuses to update when the answer has a
field that this boto3 does not know: the update would remove that field.

The function always answers CloudFormation with a PUT to the pre-signed ResponseURL, also after an
exception, and before the Lambda timeout: without an answer the stack waits for a long time. When
the work runs too long, a watchdog answers FAILED. No UpdateWebACL starts after that answer, and
the watchdog waits for one that runs: CloudFormation acts on the answer only after the last write.
target.yaml sets MaximumRetryAttempts 0, so Lambda does not run a timed-out event again.

Standard library and boto3 only. boto3 is imported at the first AWS call, so the tests run
without it.
"""

from __future__ import annotations

import itertools
import json
import logging
import random
import re
import threading
import time
import urllib.request
from dataclasses import dataclass

SAFETY_MS = 30_000  # a try ends at least this long before the Lambda timeout: time for the answer
WATCHDOG_MS = 5_000  # answer FAILED this long before the timeout when the work still runs
PUT_TRIES = 3  # tries of the PUT to the ResponseURL
REASON_MAX = 1500  # characters of Reason: the whole answer must stay under 4 KB
PRIORITIES_SHOWN = 30  # used priorities named in a refusal
UNKNOWN_SHOWN = 10  # unknown fields named in a refusal
# Create and Update: try AccessDeniedException again this long. The policy of a new role can take
# that long to apply.
DENIED_RETRY_MS = 30_000
# The wafv2 client (_boto_client): connect and read timeouts in seconds, and all the attempts of one
# call, the first one included (total_max_attempts; the max_attempts of botocore counts only the
# retries, so it would give one attempt more). TRY_MS is the longest time of one try (GetWebACL, then
# UpdateWebACL) when each attempt times out, with the standard backoff of botocore between the
# attempts (at most 1 s, then 2 s). mutate() starts a try only when TRY_MS + SAFETY_MS is left.
CONNECT_S, READ_S, ATTEMPTS = 5, 10, 3
TRY_MS = 2 * (ATTEMPTS * (CONNECT_S + READ_S) + 2 ** (ATTEMPTS - 1) - 1) * 1000
FMS_PREFIX = "FMManagedWebACL"  # the name of every web ACL that AWS Firewall Manager makes
RAW_HOOK = "labrea-webacl-rule-raw"

# AWS error codes after which the read and the update are tried again, with backoff. A lock conflict
# means another writer changed the web ACL since our read. WAFUnavailableEntityException means AWS
# WAF does not show a new rule group yet (it can take a short time after the rule group is made).
AGAIN = {
    "WAFOptimisticLockException", "WAFUnavailableEntityException", "WAFInternalErrorException",
    "ThrottlingException", "Throttling", "TooManyRequestsException", "ServiceUnavailable",
}

log = logging.getLogger("labrea-webacl-rule")
log.setLevel(logging.INFO)

_ARN = re.compile(r"^arn:aws[a-zA-Z-]*:wafv2:([a-z0-9-]+):([0-9]{12}):(regional|global)/(webacl|rulegroup)/([^/]+)/([^/]+)$")


class Refused(Exception):
    """A reason to answer FAILED. Its text shows in the stack events."""


@dataclass(frozen=True)
class Ref:
    """A web ACL or a rule group, from its ARN."""

    arn: str
    kind: str  # webacl or rulegroup
    region: str
    account: str
    scope: str  # REGIONAL or CLOUDFRONT
    name: str
    id: str

    def where(self):
        return f"the {self.scope} scope in {self.region}, account {self.account}"


def parse(arn, kind, prop):
    """The Ref of an ARN of the given kind. Refused for anything else."""
    if not arn:
        raise Refused(f"{prop} is missing.")
    m = _ARN.match(arn) if isinstance(arn, str) else None
    if not m or m.group(4) != kind:
        raise Refused(f"{prop} {arn!r} is not the ARN of a WAF {'web ACL' if kind == 'webacl' else 'rule group'}.")
    region, account, scope, _, name, rid = m.groups()
    return Ref(arn, kind, region, account, "CLOUDFRONT" if scope == "global" else "REGIONAL", name, rid)


def read_props(props):
    """(web ACL, rule group, rule name, priority) from the ResourceProperties. Refused when one is bad."""
    acl = parse(props.get("WebAclArn"), "webacl", "WebAclArn")
    group = parse(props.get("RuleGroupArn"), "rulegroup", "RuleGroupArn")
    name = props.get("RuleName")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", name):
        raise Refused(f"RuleName {name!r} is not a WAF rule name.")
    try:
        priority = int(str(props.get("Priority", "0")))
    except ValueError:
        raise Refused(f"Priority {props.get('Priority')!r} is not a number.") from None
    if priority < 0:
        raise Refused(f"Priority {priority} is less than 0.")
    return acl, group, name, priority


def physical_id(acl, name):
    return f"{acl.arn}|{name}"


def error_code(exc):
    """The AWS error code of a botocore ClientError (or of a fake with the same shape)."""
    return ((getattr(exc, "response", None) or {}).get("Error") or {}).get("Code", "")


def error_message(exc):
    return ((getattr(exc, "response", None) or {}).get("Error") or {}).get("Message", "") or str(exc)


def group_of(rule):
    """The rule group ARN a rule references, or None."""
    return ((rule.get("Statement") or {}).get("RuleGroupReferenceStatement") or {}).get("ARN")


def our_rule(name, group_arn, priority):
    return {
        "Name": name,
        "Priority": priority,
        "Statement": {"RuleGroupReferenceStatement": {"ARN": group_arn}},
        "OverrideAction": {"None": {}},  # the rule group's own actions apply: COUNT or BLOCK
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name},
    }


def first_free(used):
    return next(p for p in itertools.count() if p not in used)


def unknown_fields(raw, shape, path="", out=None):
    """The paths of the keys in raw (a JSON answer) that the botocore shape does not know, at every
    depth: a structure by its members, a list by its member, a map by its value."""
    out = [] if out is None else out
    kind = getattr(shape, "type_name", None)
    if kind == "structure" and isinstance(raw, dict):
        members = {getattr(s, "serialization", {}).get("name", n): s for n, s in shape.members.items()}
        for key, value in raw.items():
            sub = f"{path}.{key}" if path else key
            if key in members:
                unknown_fields(value, members[key], sub, out)
            else:
                out.append(sub)
    elif kind == "list" and isinstance(raw, list):
        for i, value in enumerate(raw):
            unknown_fields(value, shape.member, f"{path}[{i}]", out)
    elif kind == "map" and isinstance(raw, dict):
        for key, value in raw.items():
            unknown_fields(value, shape.value, f"{path}.{key}", out)
    return out


# The WebACL of the last raw GetWebACL answer, as the botocore after-call event gives it. botocore
# drops the fields that its model does not know when it parses an answer: only the raw body shows
# them. One event runs at a time in a Lambda instance.
_raw = {}


def _keep_raw(http_response=None, **kw):
    try:
        doc = json.loads(http_response.content)
        _raw["last"] = doc.get("WebACL") if isinstance(doc, dict) else None
    except Exception:  # the check is skipped; never fail the call for it
        _raw["last"] = None


class WebAclRule:
    """Adds and removes our one rule in a web ACL. waf(region) gives the wafv2 client of a region;
    remaining_ms() the time left before the Lambda timeout."""

    def __init__(self, waf, sleep=time.sleep, remaining_ms=lambda: 900_000):
        self.waf, self.sleep, self.remaining_ms = waf, sleep, remaining_ms
        self.writing = False  # True from the first UpdateWebACL call on
        self.gate = threading.Lock()  # held during each UpdateWebACL call
        self.closed = False  # True after close(): no UpdateWebACL starts

    def close(self):
        """No UpdateWebACL starts after this. Waits until an UpdateWebACL call that runs ends."""
        with self.gate:
            self.closed = True

    def client(self, region):
        c = self.waf(region)
        c.meta.events.register("after-call.wafv2.GetWebACL", _keep_raw, unique_id=RAW_HOOK)
        return c

    # -- the two operations

    def ensure(self, acl, group, name, priority, old=None):
        """Make the web ACL hold our rule: name, a reference to group, at priority. old is
        (rule name, rule group ARN) of the rule before a stack update: a rule like it is ours and is
        replaced in the same write. Returns True when it wrote the web ACL."""
        if (acl.scope, acl.region, acl.account) != (group.scope, group.region, group.account):
            raise Refused(
                f"Web ACL {acl.name} is in {acl.where()}. The rule group is in {group.where()}. AWS WAF uses a "
                f"rule group only in a web ACL of the same scope, region and account. Give a web ACL from "
                f"{group.where()}, or deploy the target stack where the web ACL is.")
        old_name, old_group = old or (name, group.arn)
        ours = {group.arn, old_group}

        def change(web):
            if web.get("ManagedByFirewallManager") or str(web.get("Name", "")).startswith(FMS_PREFIX):
                raise Refused(
                    f"AWS Firewall Manager manages web ACL {acl.name}, and this stack does not change such a web "
                    f"ACL. Firewall Manager lets your account add its own rule groups to it: add the rule group "
                    f"({group.arn}) by hand, between the rule groups of Firewall Manager, and deploy without "
                    f"WebAclArn.")
            rules = web.get("Rules") or []
            mine = [r for r in rules if r.get("Name") == name]
            if mine and group_of(mine[0]) not in ours:
                raise Refused(
                    f"Web ACL {acl.name} has a rule named {name} that does not reference rule group {group.name}. "
                    f"Rename or remove that rule, or deploy with another NamePrefix.")
            stale = [r for r in rules if old_name != name and r.get("Name") == old_name and group_of(r) in ours]
            if mine and not stale and group_of(mine[0]) == group.arn and mine[0].get("Priority") == priority:
                log.info("web ACL %s holds rule %s already, at priority %d", acl.name, name, priority)
                return None
            others = [r for r in rules if r.get("Name") not in ({name, old_name} if stale else {name})]
            used = {r.get("Priority"): r.get("Name") for r in others}
            if priority in used:
                shown = sorted(p for p in used if isinstance(p, int))
                listed = ", ".join(map(str, shown[:PRIORITIES_SHOWN])) + (", ..." if len(shown) > PRIORITIES_SHOWN else "")
                raise Refused(
                    f"Priority {priority} is used by rule {used[priority]} in web ACL {acl.name}. Used priorities: "
                    f"{listed}. Set RulePriority to a free one, for example {first_free(used)}. A rule with a lower "
                    f"number runs first.")
            return sorted(others + [our_rule(name, group.arn, priority)], key=lambda r: r.get("Priority", 0))

        wrote = self.mutate(acl, change, retry_denied=True)
        if wrote:
            log.info("web ACL %s: rule %s set to rule group %s at priority %d", acl.name, name, group.name, priority)
        return wrote

    def remove(self, acl, group_arns, name):
        """Remove the rule named name that references one of group_arns. A web ACL that is gone, or
        that does not hold that rule, is success. Returns True when it wrote the web ACL."""

        def change(web):
            rules = web.get("Rules") or []
            keep = [r for r in rules if not (r.get("Name") == name and group_of(r) in group_arns)]
            return None if len(keep) == len(rules) else keep

        try:
            wrote = self.mutate(acl, change)
        except Exception as e:
            if error_code(e) != "WAFNonexistentItemException":
                raise
            log.info("web ACL %s is gone: nothing to remove", acl.arn)
            return False
        log.info("web ACL %s: rule %s %s", acl.name, name, "removed" if wrote else "is not there: nothing to remove")
        return wrote

    # -- read, change, write

    def mutate(self, acl, change, retry_denied=False):
        """Read the web ACL; change(WebACL) gives its new Rules, or None for no change; write them,
        with every other updatable field as it was. Read and write again after a lock conflict, or
        while AWS WAF does not show a new rule group yet, with backoff. A new try starts only when
        it can end (TRY_MS) SAFETY_MS before the timeout. With retry_denied, also after
        AccessDeniedException during the first DENIED_RETRY_MS: the role policy of a new stack can
        take that long to apply. After close(), no write starts. Returns True when it wrote."""
        started = self.remaining_ms()
        for tries in itertools.count():
            try:
                got, unknown = self.read(acl)
                rules = change(got["WebACL"])
                if rules is None:
                    return False
                if unknown:
                    shown = ", ".join(unknown[:UNKNOWN_SHOWN]) + (", ..." if len(unknown) > UNKNOWN_SHOWN else "")
                    raise Refused(
                        f"GetWebACL gives fields of web ACL {acl.name} that the AWS SDK of this function does not "
                        f"know: {shown}. UpdateWebACL replaces the whole web ACL, so an update would remove them. "
                        f"Add the rule group to the web ACL yourself (see the guide), or try again after AWS "
                        f"updates the Lambda runtime.")
                with self.gate:
                    if self.closed:
                        raise Refused("The function ran out of time before it changed the web ACL. Try the stack "
                                      "operation again.")
                    self.writing = True
                    self.write(acl, got, rules)
                return True
            except Refused:
                raise
            except Exception as e:
                code = error_code(e)
                if code == "WAFLimitsExceededException":
                    raise Refused(
                        f"AWS WAF refused the change to web ACL {acl.name}: {error_message(e)}. The rule group needs "
                        f"2 WCUs of the web ACL's capacity. Make room in the web ACL, or add the rule group to "
                        f"another one.") from e
                denied = code == "AccessDeniedException" and retry_denied and started - self.remaining_ms() < DENIED_RETRY_MS
                if code not in AGAIN and not denied:
                    raise
                delay = min(10.0, 0.5 * 2**tries) * random.uniform(0.5, 1.0)
                if self.remaining_ms() - delay * 1000 < TRY_MS + SAFETY_MS:
                    raise Refused(
                        f"AWS WAF still answers {code} for web ACL {acl.name} after {tries + 1} tries. Try the "
                        f"stack operation again.") from e
                log.info("%s on web ACL %s: try %d again in %.1f s", code, acl.name, tries + 2, delay)
                self.sleep(delay)

    def read(self, acl):
        """GetWebACL, and the fields of its raw answer that the client's model does not know."""
        c = self.client(acl.region)
        _raw["last"] = None
        got = c.get_web_acl(Name=acl.name, Scope=acl.scope, Id=acl.id)
        raw = _raw.get("last")
        if not isinstance(raw, dict):
            log.warning("no raw GetWebACL answer: fields that the SDK does not know are not checked")
            return got, []
        return got, unknown_fields(raw, c.meta.service_model.shape_for("WebACL"))

    def write(self, acl, got, rules):
        """UpdateWebACL with every field the web ACL has that UpdateWebACL takes, and the new Rules."""
        c = self.client(acl.region)
        web = got["WebACL"]
        fields = set(c.meta.service_model.operation_model("UpdateWebACL").input_shape.members)
        args = {k: web[k] for k in fields if k in web and k not in ("Scope", "LockToken", "Rules")}
        args.update(Name=web["Name"], Id=web["Id"], Scope=acl.scope, Rules=rules, LockToken=got["LockToken"])
        c.update_web_acl(**args)


# ---- the CloudFormation side -------------------------------------------------------------------


class Answer:
    """The one answer to CloudFormation for an event. send() after the first does nothing."""

    def __init__(self, event, put, sleep, log_stream=""):
        self.event, self.put, self.sleep, self.log_stream = event, put, sleep, log_stream
        self.lock = threading.Lock()
        self.sent = None  # the status sent

    def send(self, status, reason, physical, data=None):
        with self.lock:
            if self.sent:
                return False
            self.sent = status
        if not reason:
            reason = f"See CloudWatch log stream {self.log_stream}." if self.log_stream else status
        e = self.event
        body = json.dumps({
            "Status": status,
            "Reason": reason[:REASON_MAX],
            "PhysicalResourceId": physical,
            "StackId": e.get("StackId", ""),
            "RequestId": e.get("RequestId", ""),
            "LogicalResourceId": e.get("LogicalResourceId", ""),
            "NoEcho": False,
            "Data": data or {},
        }).encode("utf-8")
        for n in range(PUT_TRIES):
            try:
                self.put(e["ResponseURL"], body)
                log.info("answered %s: %s %s", e.get("RequestType"), status, reason if status != "SUCCESS" else "")
                return True
            except Exception as exc:
                log.warning("PUT of the answer failed (try %d of %d): %s", n + 1, PUT_TRIES, exc)
                if n < PUT_TRIES - 1:
                    self.sleep(n + 1)
        log.error("could not send the answer to CloudFormation")
        return True


def put_response(url, body):
    """PUT the answer to the pre-signed URL. Its signature has no content type: send an empty one."""
    req = urllib.request.Request(url, data=body, method="PUT",
                                 headers={"Content-Type": "", "Content-Length": str(len(body))})
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()


class Handler:
    """Runs one event and answers it. waf(region) gives the wafv2 client of a region."""

    def __init__(self, waf, put=put_response, sleep=time.sleep, watchdog=True):
        self.waf, self.put, self.sleep, self.watchdog = waf, put, sleep, watchdog
        self.rule = None  # the WebAclRule of the event

    def fallback_id(self, event):
        """The PhysicalResourceId of a FAILED answer. Create: the ID a success would give when the
        run called UpdateWebACL, so that the Delete of the rollback removes what a partial run
        made; else an ID that Delete knows as a failed Create, which makes no AWS call."""
        if event.get("RequestType") != "Create":
            return event.get("PhysicalResourceId") or f"failed-create|{event.get('RequestId', '')}"
        props = event.get("ResourceProperties") or {}
        acl, name = props.get("WebAclArn"), props.get("RuleName")
        wrote = self.rule is not None and self.rule.writing
        if wrote and isinstance(acl, str) and acl and isinstance(name, str) and name:
            return f"{acl}|{name}"
        return f"failed-create|{event.get('RequestId', '')}"

    def handle(self, event, context):
        remaining = context.get_remaining_time_in_millis
        answer = Answer(event, self.put, self.sleep, getattr(context, "log_stream_name", ""))
        rule = self.rule = WebAclRule(self.waf, self.sleep, remaining)
        timer = None
        if self.watchdog:
            def out_of_time():
                rule.close()  # no write after the answer: CloudFormation can act on it at once
                answer.send("FAILED", "The function ran out of time. Try the stack operation again.",
                            self.fallback_id(event))

            timer = threading.Timer(max(0.0, (remaining() - WATCHDOG_MS) / 1000), out_of_time)
            timer.daemon = True
            timer.start()
        try:
            physical, data = self.run(event, rule)
            answer.send("SUCCESS", "", physical, data)
        except Refused as e:
            log.error("%s refused: %s", event.get("RequestType"), e)
            answer.send("FAILED", str(e), self.fallback_id(event))
        except Exception as e:
            log.exception("%s failed", event.get("RequestType"))
            answer.send("FAILED", f"{type(e).__name__}: {e}", self.fallback_id(event))
        finally:
            if timer:
                timer.cancel()
        return answer.sent

    def run(self, event, rule):
        """(PhysicalResourceId, Data) of a successful event. Refused or another exception: FAILED."""
        kind = event.get("RequestType")
        props = event.get("ResourceProperties") or {}
        if kind == "Delete":
            return self.delete(rule, event.get("PhysicalResourceId", ""), props), {}
        if kind not in ("Create", "Update"):
            raise Refused(f"Unknown RequestType {kind!r}.")
        acl, group, name, priority = read_props(props)
        new_id = physical_id(acl, name)
        old = None
        if kind == "Update":
            before = event.get("OldResourceProperties") or {}
            old_acl, old_name = str(event.get("PhysicalResourceId", "")).rpartition("|")[::2]
            if old_acl == acl.arn:  # the same web ACL: the rule before the update is replaced in place
                old = (old_name or name, before.get("RuleGroupArn") or group.arn)
        rule.ensure(acl, group, name, priority, old)
        return new_id, {"WebAclArn": acl.arn, "RuleName": name}

    @staticmethod
    def delete(rule, physical, props):
        acl_arn, _, name = physical.rpartition("|")
        try:
            acl = parse(acl_arn, "webacl", "WebAclArn")
        except Refused:
            log.info("Delete of %r: no web ACL in the ID (a Create that failed): nothing to remove", physical)
            return physical
        try:
            group = parse(props.get("RuleGroupArn"), "rulegroup", "RuleGroupArn")
        except Refused:
            log.info("Delete of %r: no rule group in the properties: nothing to remove", physical)
            return physical
        if (acl.scope, acl.region, acl.account) != (group.scope, group.region, group.account):
            log.info("Delete of %r: web ACL in %s, rule group in %s: our rule cannot be there", physical,
                     acl.where(), group.where())
            return physical
        if name:
            rule.remove(acl, {group.arn}, name)
        return physical


def regional(make):
    """waf(region): make(region) once per region, then the same client."""
    clients = {}

    def waf(region):
        if region not in clients:
            clients[region] = make(region)
        return clients[region]

    return waf


def _boto_client(region):
    import boto3  # in the Lambda runtime
    from botocore.config import Config

    conf = Config(retries={"mode": "standard", "total_max_attempts": ATTEMPTS}, connect_timeout=CONNECT_S,
                  read_timeout=READ_S)
    return boto3.client("wafv2", region_name=region, config=conf)


_waf = regional(_boto_client)


def handler(event, context):
    """The Lambda entry point: a CloudFormation custom resource event."""
    Handler(_waf).handle(event, context)
