"""In-memory fakes of the AWS calls the receiver and the web ACL custom resource make, for the unit
tests and the local shim.

Each fake takes the same keyword arguments as the boto3 client method and answers in the same
shape. Errors are raised as ClientError with the same .response["Error"]["Code"] as botocore's.
"""

import copy
import json
import re
import threading
import uuid


class ClientError(Exception):
    def __init__(self, code, message=""):
        super().__init__(f"{code}: {message}")
        self.response = {"Error": {"Code": code, "Message": message}}


class FakeDynamo:
    """put_item, delete_item and scan of one table keyed by pk and sk, with the condition
    expressions the receiver uses (any other raises, so that a change in app.py shows here)."""

    def __init__(self, page=100):
        self.items = {}  # (pk, sk) -> item
        self.page = page
        self.scans = 0
        self.after_scan = None  # called after each scan page (to play another writer)
        self.lock = threading.Lock()

    def _check(self, key, cond, names, values):
        old = self.items.get(key)
        if cond is None:
            return
        if names != {"#mod": "modified"}:
            raise AssertionError(f"FakeDynamo does not know the attribute names {names!r}")
        if cond == "attribute_not_exists(pk) OR #mod <= :m":
            ok = old is None or old["modified"]["S"] <= values[":m"]["S"]
        elif cond == "#mod = :m":
            ok = old is not None and old["modified"]["S"] == values[":m"]["S"]
        else:
            raise AssertionError(f"FakeDynamo does not know the condition {cond!r}")
        if not ok:
            raise ClientError("ConditionalCheckFailedException", "The conditional request failed")

    def put_item(self, TableName, Item, ConditionExpression=None, ExpressionAttributeNames=None,
                 ExpressionAttributeValues=None, ReturnValues="NONE"):
        key = (Item["pk"]["S"], Item["sk"]["S"])
        with self.lock:
            self._check(key, ConditionExpression, ExpressionAttributeNames, ExpressionAttributeValues)
            old = self.items.get(key)
            self.items[key] = dict(Item)
        return {"Attributes": old} if ReturnValues == "ALL_OLD" and old else {}

    def delete_item(self, TableName, Key, ConditionExpression=None, ExpressionAttributeNames=None,
                    ExpressionAttributeValues=None, ReturnValues="NONE"):
        key = (Key["pk"]["S"], Key["sk"]["S"])
        with self.lock:
            self._check(key, ConditionExpression, ExpressionAttributeNames, ExpressionAttributeValues)
            old = self.items.pop(key, None)
        return {"Attributes": old} if ReturnValues == "ALL_OLD" and old else {}

    def scan(self, TableName, ConsistentRead=False, ExclusiveStartKey=None):
        if not ConsistentRead:
            raise AssertionError("the receiver must scan with ConsistentRead")
        with self.lock:
            self.scans += 1
            keys = sorted(self.items)
            if ExclusiveStartKey:
                start = (ExclusiveStartKey["pk"]["S"], ExclusiveStartKey["sk"]["S"])
                keys = [k for k in keys if k > start]
            page = keys[: self.page]
            out = {"Items": [dict(self.items[k]) for k in page]}
        if len(keys) > self.page:
            out["LastEvaluatedKey"] = {"pk": {"S": page[-1][0]}, "sk": {"S": page[-1][1]}}
        if self.after_scan:
            self.after_scan()
        return out


# The members of two botocore wafv2 shapes (botocore data wafv2/2019-07-29), as
# client.meta.service_model gives them. The custom resource builds UpdateWebACL from these.
UPDATE_WEB_ACL_MEMBERS = (
    "Name", "Scope", "Id", "DefaultAction", "Description", "Rules", "VisibilityConfig", "DataProtectionConfig",
    "LockToken", "CustomResponseBodies", "CaptchaConfig", "ChallengeConfig", "TokenDomains", "AssociationConfig",
    "OnSourceDDoSProtectionConfig", "ApplicationConfig",
)
WEB_ACL_MEMBERS = (
    "Name", "Id", "ARN", "DefaultAction", "Description", "Rules", "VisibilityConfig", "DataProtectionConfig",
    "Capacity", "PreProcessFirewallManagerRuleGroups", "PostProcessFirewallManagerRuleGroups",
    "ManagedByFirewallManager", "LabelNamespace", "CustomResponseBodies", "CaptchaConfig", "ChallengeConfig",
    "TokenDomains", "AssociationConfig", "RetrofittedByFirewallManager", "OnSourceDDoSProtectionConfig",
    "ApplicationConfig",
)
READ_ONLY = frozenset(WEB_ACL_MEMBERS) - frozenset(UPDATE_WEB_ACL_MEMBERS)  # ARN, Capacity, the FMS fields, ...

_ARN = re.compile(r"^arn:aws[a-zA-Z-]*:wafv2:([a-z0-9-]+):([0-9]{12}):(regional|global)/(ipset|webacl|rulegroup)/([^/]+)/([^/]+)$")


def split_arn(arn):
    """(region, scope, kind, name, id) of a wafv2 ARN."""
    region, _, scope, kind, name, sid = _ARN.match(arn).groups()
    return region, "CLOUDFRONT" if scope == "global" else "REGIONAL", kind, name, sid


class _Shape:
    """A botocore shape. A model spec: a dict is a structure (member -> spec), a one-item list is a
    list of that spec, None is a shape that the fake does not describe (its value is not looked into)."""

    def __init__(self, spec):
        if isinstance(spec, dict):
            self.type_name = "structure"
            self.members = {m: _Shape(s) for m, s in spec.items()}
        elif isinstance(spec, list):
            self.type_name, self.member = "list", _Shape(spec[0])
        else:
            self.type_name = "string"
        self.serialization = {}


class _Operation:
    def __init__(self, members):
        self.input_shape = _Shape(dict.fromkeys(members))


def _parse(raw, shape):
    """What botocore's parser keeps of a JSON value: only the members its model knows, at every depth."""
    if shape.type_name == "structure" and isinstance(raw, dict):
        return {k: _parse(v, shape.members[k]) for k, v in raw.items() if k in shape.members}
    if shape.type_name == "list" and isinstance(raw, list):
        return [_parse(v, shape.member) for v in raw]
    return copy.deepcopy(raw)


class _ServiceModel:
    def __init__(self, waf):
        self.waf = waf

    def operation_model(self, name):
        if name != "UpdateWebACL":
            raise AssertionError(f"the fake model has no operation {name}")
        return _Operation(self.waf.update_members)

    def shape_for(self, name):
        if name != "WebACL":
            raise AssertionError(f"the fake model has no shape {name}")
        return _Shape({m: self.waf.nested.get(m) for m in self.waf.web_acl_members})


class _Events:
    def __init__(self):
        self.handlers = {}
        self.ids = set()

    def register(self, name, handler, unique_id=None):
        if unique_id is not None:
            if unique_id in self.ids:
                return  # as botocore: a second register with the same unique_id does nothing
            self.ids.add(unique_id)
        self.handlers.setdefault(name, []).append(handler)

    def emit(self, name, **kw):
        for h in self.handlers.get(name, []):
            h(event_name=name, **kw)


class _Meta:
    def __init__(self, waf, region):
        self.region_name = region
        self.service_model = _ServiceModel(waf)
        self.events = _Events()


class _HTTPResponse:
    def __init__(self, content):
        self.content = content
        self.status_code = 200


class FakeWAF:
    """The wafv2 API of every region: IP sets and web ACLs, with lock tokens. client(region) gives
    a client of one region: like AWS, it finds only the resources of its region.

    ip_sets: {ARN: "IPV4" or "IPV6"}.
    conflicts: how many update calls (IP set or web ACL) fail with WAFOptimisticLockException first.
    throttle: how many calls fail with WAFUnavailableEntityException first.
    unavailable: how many update_web_acl calls fail with WAFUnavailableEntityException first (a new
      rule group that AWS WAF does not show yet).
    fail: {ARN: error code}: every call on that resource fails with it.
    account: the caller's account. Like AWS, a call finds only the resources of this account.
    nested: {WebACL member: model spec} (see _Shape): the model below the top level, for the
      members that a test describes. botocore drops the fields its model does not know.
    policy: None, or policy(operation, ARN) -> bool for the web ACL calls: False is
      AccessDeniedException, as IAM answers for the ARN of the caller's account.
    capacity: the most WCUs a web ACL can use (each rule group reference counts 2, other rules 1).
    before_update: called with the IP set's ARN before each update_ip_set (to play another writer).
    on_change: called after each IP set change.
    """

    def __init__(self, ip_sets=None):
        self.ip_sets = {}  # ARN -> {"Addresses", "LockToken", "Description", "IPAddressVersion"}
        for arn, version in (ip_sets or {}).items():
            self.add_ip_set(arn, version)
        self.web_acls = {}  # ARN -> {"WebACL": raw dict (also fields the model does not know), "LockToken"}
        self.update_members = UPDATE_WEB_ACL_MEMBERS
        self.web_acl_members = WEB_ACL_MEMBERS
        self.nested = {}
        self.account = "111122223333"
        self.policy = None
        self.updates = 0  # update_ip_set calls that changed a set
        self.gets = 0
        self.conflicts = 0
        self.throttle = 0
        self.unavailable = 0
        self.fail = {}
        self.capacity = 5000
        self.calls = []  # (region, operation, kwargs)
        self.web_acl_updates = []  # the kwargs of each accepted update_web_acl
        self.before_update = None
        self.on_change = None
        self.clients = {}
        self.lock = threading.Lock()

    # -- set up

    def add_ip_set(self, arn, version):
        self.ip_sets[arn] = {"Addresses": [], "LockToken": str(uuid.uuid4()), "Description": "fake",
                             "IPAddressVersion": version}

    def add_web_acl(self, arn, web_acl):
        """web_acl: the WebACL object GetWebACL gives (Name, Id and ARN are set from arn)."""
        region, scope, kind, name, sid = split_arn(arn)
        acl = copy.deepcopy(web_acl)
        acl.update(Name=name, Id=sid, ARN=arn)
        self.web_acls[arn] = {"WebACL": acl, "LockToken": str(uuid.uuid4())}

    def client(self, region):
        if region not in self.clients:
            self.clients[region] = _Client(self, region)
        return self.clients[region]

    # -- reading the state

    def addresses(self, arn):
        return sorted(self.ip_sets[arn]["Addresses"])

    def rules(self, arn):
        return self.web_acls[arn]["WebACL"].get("Rules", [])

    def regions(self):
        return sorted({c[0] for c in self.calls})

    # -- helpers

    def _find(self, table, kind, region, Name, Scope, Id):
        for arn in table:
            r, s, k, n, i = split_arn(arn)
            if (r, s, k, n, i) == (region, Scope, kind, Name, Id) and _ARN.match(arn).group(2) == self.account:
                code = self.fail.get(arn)
                if code:
                    raise ClientError(code, f"{arn}: fake failure")
                return arn
        raise ClientError("WAFNonexistentItemException", f"no {kind} {Name}/{Id} in {Scope} {region}")

    def _throttled(self):
        if self.throttle > 0:
            self.throttle -= 1
            raise ClientError("WAFUnavailableEntityException", "try again")

    def _allowed(self, op, region, Name, Scope, Id):
        if self.policy is None:
            return
        arn = f"arn:aws:wafv2:{region}:{self.account}:{'global' if Scope == 'CLOUDFRONT' else 'regional'}/webacl/{Name}/{Id}"
        if not self.policy(op, arn):
            raise ClientError("AccessDeniedException", f"not authorized to perform wafv2:{op} on {arn}")

    def _conflict(self, entry):
        if self.conflicts > 0:
            self.conflicts -= 1
            entry["LockToken"] = str(uuid.uuid4())  # another writer changed it


class _Client:
    def __init__(self, waf, region):
        self.waf, self.region = waf, region
        self.meta = _Meta(waf, region)

    # -- IP sets

    def get_ip_set(self, Name, Scope, Id):
        w = self.waf
        w.calls.append((self.region, "GetIPSet", {"Name": Name, "Scope": Scope, "Id": Id}))
        w._throttled()
        arn = w._find(w.ip_sets, "ipset", self.region, Name, Scope, Id)
        w.gets += 1
        s = w.ip_sets[arn]
        return {"IPSet": {"Name": Name, "Id": Id, "ARN": arn, "Addresses": list(s["Addresses"]),
                          "Description": s["Description"], "IPAddressVersion": s["IPAddressVersion"]},
                "LockToken": s["LockToken"]}

    def update_ip_set(self, Name, Scope, Id, Addresses, LockToken, Description=None):
        w = self.waf
        w.calls.append((self.region, "UpdateIPSet", {"Name": Name, "Scope": Scope, "Id": Id}))
        w._throttled()
        arn = w._find(w.ip_sets, "ipset", self.region, Name, Scope, Id)
        if w.before_update:
            w.before_update(arn)
        s = w.ip_sets[arn]
        w._conflict(s)
        if LockToken != s["LockToken"]:
            raise ClientError("WAFOptimisticLockException", "the lock token is stale")
        s["Addresses"] = list(Addresses)
        if Description is not None:
            s["Description"] = Description
        s["LockToken"] = str(uuid.uuid4())
        w.updates += 1
        if w.on_change:
            w.on_change()
        return {"NextLockToken": s["LockToken"]}

    # -- web ACLs

    def get_web_acl(self, Name, Scope, Id):
        w = self.waf
        w.calls.append((self.region, "GetWebACL", {"Name": Name, "Scope": Scope, "Id": Id}))
        w._allowed("GetWebACL", self.region, Name, Scope, Id)
        w._throttled()
        arn = w._find(w.web_acls, "webacl", self.region, Name, Scope, Id)
        entry = w.web_acls[arn]
        raw = {"WebACL": copy.deepcopy(entry["WebACL"]), "LockToken": entry["LockToken"]}
        # botocore parses only the members its model knows, at every depth: the rest is in the raw body only
        parsed = {"WebACL": _parse(raw["WebACL"], self.meta.service_model.shape_for("WebACL")),
                  "LockToken": entry["LockToken"]}
        self.meta.events.emit("after-call.wafv2.GetWebACL", http_response=_HTTPResponse(json.dumps(raw).encode()),
                              parsed=parsed, model=None, context={})
        return parsed

    def update_web_acl(self, **kw):
        w = self.waf
        w.calls.append((self.region, "UpdateWebACL", kw))
        unknown = set(kw) - set(w.update_members)
        if unknown:
            raise AssertionError(f"UpdateWebACL has no parameters {sorted(unknown)} (botocore refuses them)")
        missing = {"Name", "Scope", "Id", "DefaultAction", "VisibilityConfig", "LockToken"} - set(kw)
        if missing:
            raise ClientError("ValidationException", f"missing {sorted(missing)}")
        w._allowed("UpdateWebACL", self.region, kw["Name"], kw["Scope"], kw["Id"])
        w._throttled()
        arn = w._find(w.web_acls, "webacl", self.region, kw["Name"], kw["Scope"], kw["Id"])
        entry = w.web_acls[arn]
        w._conflict(entry)
        if kw["LockToken"] != entry["LockToken"]:
            raise ClientError("WAFOptimisticLockException", "the lock token is stale")
        if w.unavailable > 0:
            w.unavailable -= 1
            raise ClientError("WAFUnavailableEntityException", "the rule group is not available yet")
        rules = kw.get("Rules", [])
        priorities = [r["Priority"] for r in rules]
        if len(set(priorities)) != len(priorities):
            raise ClientError("WAFInvalidParameterException", "Error reason: duplicate priority, field: RULE_PRIORITY")
        names = [r["Name"] for r in rules]
        if len(set(names)) != len(names):
            raise ClientError("WAFDuplicateItemException", "duplicate rule name")
        wcu = sum(2 if "RuleGroupReferenceStatement" in r["Statement"] else 1 for r in rules)
        if wcu > w.capacity:
            raise ClientError("WAFLimitsExceededException", "the web ACL uses more than its capacity")
        # UpdateWebACL replaces the whole web ACL: every updatable field not given is gone. Only
        # the read-only fields stay (AWS's own list: the SDK model the tests give may be older).
        old = entry["WebACL"]
        new = {k: v for k, v in old.items() if k in READ_ONLY}
        new.update({k: copy.deepcopy(v) for k, v in kw.items() if k not in ("Scope", "LockToken")})
        new["Capacity"] = wcu
        entry["WebACL"] = new
        entry["LockToken"] = str(uuid.uuid4())
        w.web_acl_updates.append(copy.deepcopy(kw))
        return {"NextLockToken": entry["LockToken"]}


class FakeSecrets:
    def __init__(self, token):
        self.token = token
        self.calls = 0

    def get_secret_value(self, SecretId):
        self.calls += 1
        return {"ARN": SecretId, "SecretString": self.token}
