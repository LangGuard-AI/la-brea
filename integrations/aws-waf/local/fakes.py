"""In-memory fakes of the AWS calls the receiver makes, for the unit tests and the local shim.

Each fake takes the same keyword arguments as the boto3 client method and answers in the same
shape. Errors are raised as ClientError with the same .response["Error"]["Code"] as botocore's.
"""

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


class FakeWAF:
    """get_ip_set and update_ip_set of IP sets, with lock tokens.

    conflicts: how many update_ip_set calls fail with WAFOptimisticLockException first.
    throttle: how many calls (get or update) fail with WAFUnavailableEntityException first.
    before_update: called with the set's key before each update_ip_set (to play another writer).
    on_change: called after each change.
    """

    def __init__(self, sets):
        self.sets = {}  # (name, id) -> {"Addresses": [...], "LockToken": str, "Description": str}
        for name, sid in sets:
            self.sets[(name, sid)] = {"Addresses": [], "LockToken": str(uuid.uuid4()), "Description": "fake"}
        self.updates = 0
        self.gets = 0
        self.conflicts = 0
        self.throttle = 0
        self.before_update = None
        self.on_change = None

    def _throttled(self):
        if self.throttle > 0:
            self.throttle -= 1
            raise ClientError("WAFUnavailableEntityException", "try again")

    def get_ip_set(self, Name, Scope, Id):
        self._throttled()
        self.gets += 1
        s = self.sets[(Name, Id)]
        return {"IPSet": {"Name": Name, "Id": Id, "Addresses": list(s["Addresses"]), "Description": s["Description"]},
                "LockToken": s["LockToken"]}

    def update_ip_set(self, Name, Scope, Id, Addresses, LockToken, Description=None):
        self._throttled()
        if self.before_update:
            self.before_update((Name, Id))
        s = self.sets[(Name, Id)]
        if self.conflicts > 0:
            self.conflicts -= 1
            s["LockToken"] = str(uuid.uuid4())  # another writer changed it
        if LockToken != s["LockToken"]:
            raise ClientError("WAFOptimisticLockException", "the lock token is stale")
        s["Addresses"] = list(Addresses)
        if Description is not None:
            s["Description"] = Description
        s["LockToken"] = str(uuid.uuid4())
        self.updates += 1
        if self.on_change:
            self.on_change()
        return {"NextLockToken": s["LockToken"]}

    def addresses(self, name, sid):
        return sorted(self.sets[(name, sid)]["Addresses"])


class FakeSecrets:
    def __init__(self, token):
        self.token = token
        self.calls = 0

    def get_secret_value(self, SecretId):
        self.calls += 1
        return {"ARN": SecretId, "SecretString": self.token}
