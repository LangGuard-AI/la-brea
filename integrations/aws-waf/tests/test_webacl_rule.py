"""src/webacl_rule.py: the custom resource that adds the rule group to a web ACL that exists."""

import copy
import fnmatch
import http.server
import json
import logging
import os
import re
import sys
import threading
import types
import unittest
from unittest import mock

from helpers import ACCOUNT, ROOT  # first: it puts src/ and local/ on the path

import fakes  # noqa: E402
import webacl_rule as wr  # noqa: E402
from fakes import FakeWAF  # noqa: E402

ACL = f"arn:aws:wafv2:eu-west-1:{ACCOUNT}:regional/webacl/site/acl-id"
ACL2 = f"arn:aws:wafv2:eu-west-1:{ACCOUNT}:regional/webacl/other-site/acl2-id"
GROUP = f"arn:aws:wafv2:eu-west-1:{ACCOUNT}:regional/rulegroup/labrea-feed/rg-id"
GROUP2 = f"arn:aws:wafv2:eu-west-1:{ACCOUNT}:regional/rulegroup/blue-feed/rg2-id"
CF_ACL = f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/webacl/site/cfacl-id"
CF_GROUP = f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/rulegroup/labrea-feed/cfrg-id"
OFFICE = f"arn:aws:wafv2:eu-west-1:{ACCOUNT}:regional/ipset/office/office-id"
OTHER_ACL = "arn:aws:wafv2:eu-west-1:444455556666:regional/webacl/site/acl-id"  # same name and ID, another account
NAME = "labrea-feed"

# The model below the top level for Rules, as far as the tests below need it (botocore's names).
RULES_MODEL = [{
    "Name": None, "Priority": None, "Action": None, "OverrideAction": None, "VisibilityConfig": None,
    "RuleLabels": None, "Statement": {
        "IPSetReferenceStatement": None, "ManagedRuleGroupStatement": None, "RuleGroupReferenceStatement": None,
        "RateBasedStatement": {"Limit": None, "AggregateKeyType": None},
    },
}]


def rate_rule(**extra):
    return {"Name": "rate", "Priority": 20, "Action": {"Block": {}},
            "Statement": {"RateBasedStatement": dict({"Limit": 1000, "AggregateKeyType": "IP"}, **extra)},
            "VisibilityConfig": vis("rate")}

wr.log.addHandler(logging.NullHandler())  # the refusals are logged as errors: keep the test output clean


def vis(name):
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name}


def full_web_acl():
    """A WebACL as GetWebACL gives it, with every field of the model set (Name, Id and ARN come
    from the ARN)."""
    return {
        "DefaultAction": {"Block": {"CustomResponse": {"ResponseCode": 403, "CustomResponseBodyKey": "denied"}}},
        "Description": "The web ACL of the site",
        "Rules": [
            {"Name": "allow-office", "Priority": 1, "Action": {"Allow": {}},
             "Statement": {"IPSetReferenceStatement": {"ARN": OFFICE}}, "VisibilityConfig": vis("allow-office"),
             "RuleLabels": [{"Name": "office"}]},
            {"Name": "aws-common", "Priority": 10, "OverrideAction": {"None": {}},
             "Statement": {"ManagedRuleGroupStatement": {"VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet"}},
             "VisibilityConfig": vis("aws-common")},
        ],
        "VisibilityConfig": vis("site"),
        "DataProtectionConfig": {"DataProtections": [
            {"Field": {"FieldType": "SINGLE_HEADER", "FieldKeys": ["authorization"]}, "Action": "SUBSTITUTION"}]},
        "Capacity": 703,
        "PreProcessFirewallManagerRuleGroups": [],
        "PostProcessFirewallManagerRuleGroups": [],
        "ManagedByFirewallManager": False,
        "LabelNamespace": f"awswaf:{ACCOUNT}:webacl:site:",
        "CustomResponseBodies": {"denied": {"ContentType": "TEXT_PLAIN", "Content": "denied"}},
        "CaptchaConfig": {"ImmunityTimeProperty": {"ImmunityTime": 300}},
        "ChallengeConfig": {"ImmunityTimeProperty": {"ImmunityTime": 600}},
        "TokenDomains": ["www.example.com"],
        "AssociationConfig": {"RequestBody": {"API_GATEWAY": {"DefaultSizeInspectionLimit": "KB_32"}}},
        "RetrofittedByFirewallManager": False,
        "OnSourceDDoSProtectionConfig": {"ALBLowReputationMode": "ACTIVE_UNDER_DDOS"},
        "ApplicationConfig": {"Attributes": [{"Name": "application", "Values": ["shop"]}]},
    }


class Clock:
    def __init__(self):
        self.t = 0.0


class Context:
    """A Lambda context: the timeout is deadline seconds after the start."""

    log_stream_name = "2027/01/15/[$LATEST]0123456789abcdef"

    def __init__(self, clock, deadline=300):
        self.clock, self.deadline = clock, deadline

    def get_remaining_time_in_millis(self):
        return int((self.deadline - self.clock.t) * 1000)


class Rig:
    def __init__(self, acls=(ACL,)):
        self.waf = FakeWAF()
        for arn in acls:
            self.waf.add_web_acl(arn, full_web_acl())
        self.clock, self.sleeps, self.answers = Clock(), [], []
        self.put_fails = 0

    def sleep(self, s):
        self.sleeps.append(s)
        self.clock.t += s

    def put(self, url, body):
        if self.put_fails > 0:
            self.put_fails -= 1
            raise OSError("connection reset")
        self.answers.append((url, json.loads(body), len(body)))

    def run(self, kind, props=None, physical=None, old=None, deadline=300, watchdog=False):
        """Run one event through the handler. Returns the answer CloudFormation got."""
        props = props if props is not None else self.props()
        event = {
            "RequestType": kind, "ResponseURL": "https://cloudformation-custom-resource-response.example/x?sig=1",
            "StackId": f"arn:aws:cloudformation:eu-west-1:{ACCOUNT}:stack/labrea-waf/1",
            "RequestId": "req-1", "LogicalResourceId": "WebAclRule", "ResourceType": "Custom::WebAclRule",
            "ResourceProperties": dict(props, ServiceToken="arn:aws:lambda:eu-west-1:111122223333:function:x"),
        }
        if physical is not None:
            event["PhysicalResourceId"] = physical
        if old is not None:
            event["OldResourceProperties"] = old
        n = len(self.answers)
        wr.Handler(self.waf.client, put=self.put, sleep=self.sleep, watchdog=watchdog).handle(
            event, Context(self.clock, deadline))
        self.assertOneAnswer(n)
        return self.answers[-1][1]

    def assertOneAnswer(self, before):
        if len(self.answers) != before + 1:
            raise AssertionError(f"{len(self.answers) - before} answers, want 1")

    @staticmethod
    def props(acl=ACL, group=GROUP, name=NAME, priority="0"):
        return {"WebAclArn": acl, "RuleGroupArn": group, "RuleName": name, "Priority": priority}

    def rules(self, acl=ACL):
        return {r["Name"]: r for r in self.waf.rules(acl)}

    def ops(self, op):
        return [c for c in self.waf.calls if c[1] == op]


class Ensure(unittest.TestCase):
    def test_fixture_sets_every_field(self):
        self.assertEqual(set(full_web_acl()) | {"Name", "Id", "ARN"}, set(fakes.WEB_ACL_MEMBERS))

    def test_adds_one_rule_and_keeps_every_field(self):
        rig = Rig()
        answer = rig.run("Create")
        self.assertEqual(answer["Status"], "SUCCESS", answer["Reason"])
        self.assertEqual(answer["PhysicalResourceId"], f"{ACL}|{NAME}")
        sent = rig.waf.web_acl_updates[-1]
        before = full_web_acl()
        # every updatable field of the model went into the call, with its value from GetWebACL
        self.assertEqual(set(sent), set(fakes.UPDATE_WEB_ACL_MEMBERS))
        for k in set(fakes.UPDATE_WEB_ACL_MEMBERS) - {"Name", "Id", "Scope", "LockToken", "Rules"}:
            self.assertEqual(sent[k], before[k], k)
        self.assertEqual((sent["Name"], sent["Id"], sent["Scope"]), ("site", "acl-id", "REGIONAL"))
        # the rules: the two of the web ACL as they were, and ours, in priority order
        self.assertEqual([r["Name"] for r in sent["Rules"]], [NAME, "allow-office", "aws-common"])
        self.assertEqual(sent["Rules"][1:], before["Rules"])
        self.assertEqual(sent["Rules"][0], {
            "Name": NAME, "Priority": 0, "Statement": {"RuleGroupReferenceStatement": {"ARN": GROUP}},
            "OverrideAction": {"None": {}}, "VisibilityConfig": vis(NAME)})
        # and the web ACL after the full replace still has all of them
        after = rig.waf.web_acls[ACL]["WebACL"]
        for k, v in before.items():
            if k not in ("Rules", "Capacity"):
                self.assertEqual(after[k], v, k)

    def test_fields_that_aws_adds_later_are_kept(self):
        rig = Rig()
        rig.waf.update_members += ("FutureConfig",)  # a newer SDK in the Lambda runtime
        rig.waf.web_acl_members += ("FutureConfig",)
        rig.waf.web_acls[ACL]["WebACL"]["FutureConfig"] = {"Mode": "ON"}
        self.assertEqual(rig.run("Create")["Status"], "SUCCESS")
        self.assertEqual(rig.waf.web_acl_updates[-1]["FutureConfig"], {"Mode": "ON"})

    def test_field_the_sdk_does_not_know_is_refused(self):
        rig = Rig()
        # an older SDK: GetWebACL drops ApplicationConfig, and UpdateWebACL cannot send it
        rig.waf.update_members = tuple(m for m in rig.waf.update_members if m != "ApplicationConfig")
        rig.waf.web_acl_members = tuple(m for m in rig.waf.web_acl_members if m != "ApplicationConfig")
        answer = rig.run("Create")
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn("ApplicationConfig", answer["Reason"])
        self.assertEqual(rig.ops("UpdateWebACL"), [])

    def test_nested_field_the_sdk_does_not_know_is_refused(self):
        rig = Rig()
        rig.waf.nested["Rules"] = copy.deepcopy(RULES_MODEL)  # an SDK without EvaluationWindowSec
        rig.waf.web_acls[ACL]["WebACL"]["Rules"].append(rate_rule(EvaluationWindowSec=60))
        parsed = rig.waf.client("eu-west-1").get_web_acl(Name="site", Scope="REGIONAL", Id="acl-id")
        self.assertNotIn("EvaluationWindowSec", parsed["WebACL"]["Rules"][2]["Statement"]["RateBasedStatement"])
        answer = rig.run("Create")
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn("Rules[2].Statement.RateBasedStatement.EvaluationWindowSec", answer["Reason"])
        self.assertEqual(rig.ops("UpdateWebACL"), [])

    def test_nested_field_the_sdk_knows_is_kept(self):
        rig = Rig()
        rig.waf.nested["Rules"] = copy.deepcopy(RULES_MODEL)
        rig.waf.nested["Rules"][0]["Statement"]["RateBasedStatement"]["EvaluationWindowSec"] = None
        rig.waf.web_acls[ACL]["WebACL"]["Rules"].append(rate_rule(EvaluationWindowSec=60))
        self.assertEqual(rig.run("Create")["Status"], "SUCCESS")
        self.assertEqual(rig.rules()["rate"]["Statement"]["RateBasedStatement"]["EvaluationWindowSec"], 60)

    def test_unknown_field_paths(self):
        model = fakes._Shape({"Rules": copy.deepcopy(RULES_MODEL), "Name": None})
        raw = {"Name": "site", "New": 1, "Rules": [rate_rule(), rate_rule(Window=5, Other=1)]}
        self.assertEqual(wr.unknown_fields(raw, model), [
            "New", "Rules[1].Statement.RateBasedStatement.Window", "Rules[1].Statement.RateBasedStatement.Other"])

    def test_unknown_field_does_not_stop_a_read_only_run(self):
        rig = Rig()
        rig.run("Create")
        rig.waf.web_acl_members = tuple(m for m in rig.waf.web_acl_members if m != "ApplicationConfig")
        rig.waf.web_acls[ACL]["WebACL"]["ApplicationConfig"] = {"Attributes": []}
        self.assertEqual(rig.run("Delete", physical=f"{ACL}|{NAME}", props=Rig.props(group=GROUP2))["Status"],
                         "SUCCESS")  # nothing of ours to remove: no write, no refusal

    def test_create_is_idempotent(self):
        rig = Rig()
        rig.run("Create")
        updates = len(rig.ops("UpdateWebACL"))
        answer = rig.run("Create")  # for example a retried event
        self.assertEqual((answer["Status"], answer["PhysicalResourceId"]), ("SUCCESS", f"{ACL}|{NAME}"))
        self.assertEqual(len(rig.ops("UpdateWebACL")), updates)

    def test_priority_in_use(self):
        rig = Rig()
        answer = rig.run("Create", Rig.props(priority="10"))
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn("Priority 10 is used by rule aws-common", answer["Reason"])
        self.assertIn("Used priorities: 1, 10", answer["Reason"])
        self.assertIn("for example 0", answer["Reason"])
        self.assertEqual(rig.ops("UpdateWebACL"), [])

    def test_free_priority_suggestion(self):
        self.assertEqual(wr.first_free({0: "a", 1: "b", 3: "c"}), 2)

    def test_rule_with_our_name_and_another_rule_group(self):
        rig = Rig()
        acl = rig.waf.web_acls[ACL]["WebACL"]
        acl["Rules"].append({"Name": NAME, "Priority": 5, "OverrideAction": {"None": {}},
                             "Statement": {"RuleGroupReferenceStatement": {"ARN": GROUP2}}, "VisibilityConfig": vis(NAME)})
        answer = rig.run("Create")
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn(f"has a rule named {NAME} that does not reference rule group labrea-feed", answer["Reason"])
        self.assertEqual(rig.ops("UpdateWebACL"), [])
        # the Delete of the rollback leaves that rule alone, also for the ID a success would give
        for physical in (answer["PhysicalResourceId"], f"{ACL}|{NAME}"):
            self.assertEqual(rig.run("Delete", physical=physical)["Status"], "SUCCESS")
        self.assertEqual(rig.rules()[NAME]["Statement"]["RuleGroupReferenceStatement"]["ARN"], GROUP2)

    def test_firewall_manager(self):
        rig = Rig()
        rig.waf.web_acls[ACL]["WebACL"]["ManagedByFirewallManager"] = True
        answer = rig.run("Create")
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn("Firewall Manager", answer["Reason"])
        self.assertIn("by hand", answer["Reason"])
        fms = f"arn:aws:wafv2:eu-west-1:{ACCOUNT}:regional/webacl/FMManagedWebACLV2-policy-1/fms-id"
        rig.waf.add_web_acl(fms, full_web_acl())
        answer = rig.run("Create", Rig.props(acl=fms))
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn("Firewall Manager", answer["Reason"])
        self.assertEqual(rig.ops("UpdateWebACL"), [])

    def test_scope_region_and_account_must_match(self):
        rig = Rig(acls=(ACL, CF_ACL))
        for acl, group, where in (
            (ACL, CF_GROUP, "the CLOUDFRONT scope in us-east-1"),
            (CF_ACL, GROUP, "the REGIONAL scope in eu-west-1"),
            (ACL, GROUP.replace("eu-west-1", "eu-central-1"), "the REGIONAL scope in eu-central-1"),
            (ACL, GROUP.replace(ACCOUNT, "444455556666"), "account 444455556666"),
        ):
            answer = rig.run("Create", Rig.props(acl=acl, group=group))
            self.assertEqual(answer["Status"], "FAILED", (acl, group))
            self.assertIn("same scope, region and account", answer["Reason"])
            self.assertIn(where, answer["Reason"])
        self.assertEqual(rig.waf.calls, [])  # refused before any AWS call

    def test_cloudfront_web_acl_in_us_east_1(self):
        rig = Rig(acls=(CF_ACL,))
        answer = rig.run("Create", Rig.props(acl=CF_ACL, group=CF_GROUP))
        self.assertEqual(answer["Status"], "SUCCESS", answer["Reason"])
        self.assertEqual({(c[0], c[2]["Scope"]) for c in rig.waf.calls}, {("us-east-1", "CLOUDFRONT")})

    def test_bad_properties(self):
        rig = Rig()
        for props, text in (
            (Rig.props(acl="nope"), "WebAclArn 'nope' is not the ARN of a WAF web ACL"),
            (Rig.props(acl=""), "WebAclArn is missing"),
            (Rig.props(acl=GROUP), "is not the ARN of a WAF web ACL"),
            (Rig.props(group=ACL), "is not the ARN of a WAF rule group"),
            (Rig.props(priority="x"), "is not a number"),
            (Rig.props(priority="-1"), "less than 0"),
            (Rig.props(name="bad name"), "is not a WAF rule name"),
        ):
            answer = rig.run("Create", props)
            self.assertEqual(answer["Status"], "FAILED", props)
            self.assertIn(text, answer["Reason"])
        self.assertEqual(rig.waf.calls, [])


class Retries(unittest.TestCase):
    def test_lock_conflict_reads_again(self):
        rig = Rig()
        rig.waf.conflicts = 2
        self.assertEqual(rig.run("Create")["Status"], "SUCCESS")
        self.assertEqual(len(rig.ops("GetWebACL")), 3)
        self.assertEqual(len(rig.sleeps), 2)
        self.assertIn(NAME, rig.rules())

    def test_unavailable_rule_group_is_tried_again(self):
        rig = Rig()
        rig.waf.unavailable = 3  # the new rule group is not visible to AWS WAF yet
        self.assertEqual(rig.run("Create")["Status"], "SUCCESS")
        self.assertEqual(len(rig.sleeps), 3)
        self.assertLess(rig.sleeps[0], rig.sleeps[2])
        self.assertIn(NAME, rig.rules())

    def test_retries_stop_before_the_timeout(self):
        rig = Rig()
        rig.waf.unavailable = 1000
        client = rig.waf.client("eu-west-1")
        real, starts = client.get_web_acl, []

        def get(**kw):  # the start of each try
            starts.append(rig.clock.t)
            return real(**kw)

        client.get_web_acl = get
        answer = rig.run("Create", deadline=300)
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn("still answers WAFUnavailableEntityException", answer["Reason"])
        self.assertGreater(len(starts), 3)
        # a try starts only when one read and one write can end SAFETY_MS before the timeout
        self.assertLessEqual(max(starts), 300 - (wr.TRY_MS + wr.SAFETY_MS) / 1000)
        self.assertNotIn(NAME, rig.rules())

    def test_client_config_gives_the_try_time(self):
        made = {}
        boto3, config = types.ModuleType("boto3"), types.ModuleType("botocore.config")
        boto3.client = lambda service, **kw: made.update(kw, service=service)
        config.Config = lambda **kw: kw
        with mock.patch.dict(sys.modules, {"boto3": boto3, "botocore": types.ModuleType("botocore"),
                                           "botocore.config": config}):
            wr._boto_client("eu-west-1")
        self.assertEqual(made["config"], {"retries": {"mode": "standard", "total_max_attempts": wr.ATTEMPTS},
                                          "connect_timeout": wr.CONNECT_S, "read_timeout": wr.READ_S})
        # The attempts that botocore makes (botocore/args.py, _compute_retry_max_attempts): with
        # total_max_attempts, that number; with max_attempts only, that number of retries + the first.
        retries = made["config"]["retries"]
        attempts = retries.get("total_max_attempts", retries.get("max_attempts", 2) + 1)
        self.assertEqual(attempts, 3)
        # every attempt of GetWebACL and UpdateWebACL times out, with botocore's backoff (1 s, 2 s)
        self.assertEqual(wr.TRY_MS, 2 * (attempts * (5 + 10) + 1 + 2) * 1000)

    def test_capacity(self):
        rig = Rig()
        rig.waf.capacity = 3  # the two rules use 2 WCUs: no room for the 2 of the rule group
        answer = rig.run("Create")
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn("2 WCUs", answer["Reason"])
        self.assertEqual(rig.sleeps, [])

    def test_other_errors_are_not_retried(self):
        rig = Rig()
        rig.waf.fail[ACL] = "WAFInvalidParameterException"
        answer = rig.run("Create")
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn("WAFInvalidParameterException", answer["Reason"])
        self.assertEqual(rig.sleeps, [])

    def test_access_denied_is_tried_again_for_a_short_time(self):
        rig = Rig()
        denials = [2]

        def policy(op, arn):  # the policy of the new role applies after two calls
            denials[0] -= 1
            return denials[0] < 0

        rig.waf.policy = policy
        self.assertEqual(rig.run("Create")["Status"], "SUCCESS")
        self.assertEqual(len(rig.sleeps), 2)
        rig.waf.policy = lambda op, arn: False  # refused for good
        rig.clock.t = 0
        answer = rig.run("Update", Rig.props(priority="5"), physical=f"{ACL}|{NAME}", old=Rig.props())
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn("AccessDeniedException", answer["Reason"])
        self.assertGreaterEqual(rig.clock.t, wr.DENIED_RETRY_MS / 1000)
        self.assertLess(rig.clock.t, wr.DENIED_RETRY_MS / 1000 + 11)
        sleeps = len(rig.sleeps)
        answer = rig.run("Delete", physical=f"{ACL}|{NAME}")  # a Delete does not wait
        self.assertEqual(answer["Status"], "FAILED")
        self.assertEqual(len(rig.sleeps), sleeps)


class Update(unittest.TestCase):
    def test_new_priority_in_place(self):
        rig = Rig()
        first = rig.run("Create")
        answer = rig.run("Update", Rig.props(priority="5"), physical=first["PhysicalResourceId"], old=Rig.props())
        self.assertEqual((answer["Status"], answer["PhysicalResourceId"]), ("SUCCESS", f"{ACL}|{NAME}"))
        self.assertEqual(rig.rules()[NAME]["Priority"], 5)
        self.assertEqual([r["Name"] for r in rig.waf.rules(ACL)], ["allow-office", NAME, "aws-common"])

    def test_new_priority_in_use(self):
        rig = Rig()
        rig.run("Create")
        answer = rig.run("Update", Rig.props(priority="1"), physical=f"{ACL}|{NAME}", old=Rig.props())
        self.assertEqual(answer["Status"], "FAILED")
        self.assertEqual(answer["PhysicalResourceId"], f"{ACL}|{NAME}")  # the old ID: nothing replaced
        self.assertEqual(rig.rules()[NAME]["Priority"], 0)

    def test_new_web_acl_gives_a_new_id(self):
        rig = Rig(acls=(ACL, ACL2))
        rig.run("Create")
        answer = rig.run("Update", Rig.props(acl=ACL2), physical=f"{ACL}|{NAME}", old=Rig.props())
        self.assertEqual((answer["Status"], answer["PhysicalResourceId"]), ("SUCCESS", f"{ACL2}|{NAME}"))
        self.assertIn(NAME, rig.rules(ACL2))
        self.assertIn(NAME, rig.rules(ACL))  # until CloudFormation deletes the old ID
        self.assertEqual(rig.run("Delete", Rig.props(), physical=f"{ACL}|{NAME}")["Status"], "SUCCESS")
        self.assertNotIn(NAME, rig.rules(ACL))
        self.assertIn(NAME, rig.rules(ACL2))

    def test_new_name_prefix_in_the_same_web_acl(self):
        rig = Rig()
        rig.run("Create")
        new = Rig.props(name="blue-feed", group=GROUP2)
        answer = rig.run("Update", new, physical=f"{ACL}|{NAME}", old=Rig.props())
        self.assertEqual((answer["Status"], answer["PhysicalResourceId"]), ("SUCCESS", f"{ACL}|blue-feed"))
        rules = rig.rules()
        self.assertNotIn(NAME, rules)  # replaced in the same write: the priority stays free
        self.assertEqual(rules["blue-feed"]["Statement"]["RuleGroupReferenceStatement"]["ARN"], GROUP2)
        self.assertEqual(rig.run("Delete", Rig.props(), physical=f"{ACL}|{NAME}")["Status"], "SUCCESS")
        self.assertIn("blue-feed", rig.rules())

    def test_new_rule_group_with_the_same_id(self):
        rig = Rig()
        rig.run("Create")
        answer = rig.run("Update", Rig.props(group=GROUP2), physical=f"{ACL}|{NAME}", old=Rig.props())
        self.assertEqual((answer["Status"], answer["PhysicalResourceId"]), ("SUCCESS", f"{ACL}|{NAME}"))
        self.assertEqual(rig.rules()[NAME]["Statement"]["RuleGroupReferenceStatement"]["ARN"], GROUP2)


class Delete(unittest.TestCase):
    def test_removes_our_rule_only(self):
        rig = Rig()
        rig.run("Create")
        answer = rig.run("Delete", physical=f"{ACL}|{NAME}")
        self.assertEqual((answer["Status"], answer["PhysicalResourceId"]), ("SUCCESS", f"{ACL}|{NAME}"))
        self.assertEqual(rig.waf.rules(ACL), full_web_acl()["Rules"])
        sent = rig.waf.web_acl_updates[-1]
        self.assertEqual(sent["ApplicationConfig"], full_web_acl()["ApplicationConfig"])  # fields kept here too

    def test_rule_already_gone(self):
        rig = Rig()
        answer = rig.run("Delete", physical=f"{ACL}|{NAME}")
        self.assertEqual(answer["Status"], "SUCCESS")
        self.assertEqual(rig.ops("UpdateWebACL"), [])

    def test_web_acl_gone(self):
        rig = Rig()
        rig.run("Create")
        del rig.waf.web_acls[ACL]
        self.assertEqual(rig.run("Delete", physical=f"{ACL}|{NAME}")["Status"], "SUCCESS")

    def test_id_of_a_failed_create(self):
        rig = Rig()
        for physical in ("failed-create|req-1", "nope|labrea-feed", ""):
            answer = rig.run("Delete", physical=physical)
            self.assertEqual((answer["Status"], answer["PhysicalResourceId"]), ("SUCCESS", physical))
        self.assertEqual(rig.waf.calls, [])

    def test_rollback_after_a_failed_create(self):
        rig = Rig()
        failed = rig.run("Create", Rig.props(priority="1"))  # refused before UpdateWebACL
        self.assertEqual((failed["Status"], failed["PhysicalResourceId"]), ("FAILED", "failed-create|req-1"))
        calls = len(rig.waf.calls)
        self.assertEqual(rig.run("Delete", Rig.props(priority="1"), physical=failed["PhysicalResourceId"])["Status"],
                         "SUCCESS")
        self.assertEqual(len(rig.waf.calls), calls)  # no AWS call
        self.assertEqual(rig.waf.rules(ACL), full_web_acl()["Rules"])

    def test_rollback_after_a_failed_update_call(self):
        rig = Rig()
        rig.waf.capacity = 3  # UpdateWebACL itself fails
        failed = rig.run("Create")
        self.assertEqual((failed["Status"], failed["PhysicalResourceId"]), ("FAILED", f"{ACL}|{NAME}"))
        self.assertEqual(rig.run("Delete", physical=failed["PhysicalResourceId"])["Status"], "SUCCESS")
        self.assertEqual(rig.waf.rules(ACL), full_web_acl()["Rules"])

    def test_rollback_of_a_web_acl_in_another_account(self):
        rig = Rig()
        rig.waf.policy = lambda op, arn: arn.startswith(f"arn:aws:wafv2:eu-west-1:{ACCOUNT}:")
        failed = rig.run("Create", Rig.props(acl=OTHER_ACL))
        self.assertEqual((failed["Status"], failed["PhysicalResourceId"]), ("FAILED", "failed-create|req-1"))
        # also the ID a success would give: Delete knows that our rule cannot be there
        for physical in (failed["PhysicalResourceId"], f"{OTHER_ACL}|{NAME}"):
            self.assertEqual(rig.run("Delete", Rig.props(acl=OTHER_ACL), physical=physical)["Status"], "SUCCESS")
        self.assertEqual(rig.waf.calls, [])

    def test_create_without_properties_gets_a_failed_create_id(self):
        rig = Rig()
        answer = rig.run("Create", {})
        self.assertEqual((answer["Status"], answer["PhysicalResourceId"]), ("FAILED", "failed-create|req-1"))


class Answers(unittest.TestCase):
    def test_answer_shape(self):
        rig = Rig()
        rig.run("Create")
        url, body, size = rig.answers[-1]
        self.assertEqual(url, "https://cloudformation-custom-resource-response.example/x?sig=1")
        self.assertEqual(set(body), {"Status", "Reason", "PhysicalResourceId", "StackId", "RequestId",
                                     "LogicalResourceId", "NoEcho", "Data"})
        self.assertEqual((body["RequestId"], body["LogicalResourceId"]), ("req-1", "WebAclRule"))
        self.assertEqual(body["Data"], {"WebAclArn": ACL, "RuleName": NAME})
        self.assertIn(Context.log_stream_name, body["Reason"])

    def test_long_reason_fits(self):
        rig = Rig()
        rig.waf.web_acls[ACL]["WebACL"]["Rules"] = [
            {"Name": f"r{i}", "Priority": i, "Action": {"Allow": {}}, "Statement": {}, "VisibilityConfig": vis("r")}
            for i in range(2000)]
        answer = rig.run("Create")
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn("Used priorities: 0, 1, 2,", answer["Reason"])
        self.assertIn("29, ...", answer["Reason"])
        self.assertIn("for example 2000", answer["Reason"])
        self.assertLess(rig.answers[-1][2], 4096)

    def test_answer_after_an_exception(self):
        rig = Rig()

        def broken(*a, **kw):
            raise KeyError("Rules")

        orig = wr.WebAclRule.ensure
        wr.WebAclRule.ensure = broken
        try:
            answer = rig.run("Create")
        finally:
            wr.WebAclRule.ensure = orig
        self.assertEqual(answer["Status"], "FAILED")
        self.assertIn("KeyError", answer["Reason"])
        self.assertEqual(answer["PhysicalResourceId"], "failed-create|req-1")  # no UpdateWebACL call

    def test_answer_when_boto3_is_missing(self):
        rig = Rig()

        def no_boto(region):
            raise ModuleNotFoundError("No module named 'boto3'")

        n = len(rig.answers)
        wr.Handler(no_boto, put=rig.put, sleep=rig.sleep, watchdog=False).handle(
            {"RequestType": "Create", "ResponseURL": "https://x.example/r", "RequestId": "r",
             "ResourceProperties": Rig.props()}, Context(rig.clock))
        rig.assertOneAnswer(n)
        self.assertEqual(rig.answers[-1][1]["Status"], "FAILED")

    def test_put_is_tried_again(self):
        rig = Rig()
        rig.put_fails = 2
        self.assertEqual(rig.run("Create")["Status"], "SUCCESS")
        self.assertEqual(rig.sleeps[-2:], [1, 2])

    def test_watchdog_answers_before_the_timeout(self):
        rig = Rig()
        release, answered = threading.Event(), threading.Event()
        client = rig.waf.client("eu-west-1")
        real = client.get_web_acl

        def stuck(**kw):  # an AWS call that does not come back in time
            release.wait(10)
            return real(**kw)

        client.get_web_acl = stuck

        def put(url, body):
            rig.answers.append((url, json.loads(body), len(body)))
            answered.set()

        start = wr.time.monotonic()
        done = threading.Thread(target=wr.Handler(rig.waf.client, put=put, sleep=rig.sleep).handle, args=(
            {"RequestType": "Create", "ResponseURL": "https://x.example/r", "RequestId": "r",
             "ResourceProperties": Rig.props()},
            type("Ctx", (), {"get_remaining_time_in_millis": lambda self: wr.WATCHDOG_MS + 200})()))
        done.start()
        self.assertTrue(answered.wait(5))
        self.assertLess(wr.time.monotonic() - start, 3)
        self.assertEqual(rig.answers[-1][1]["Status"], "FAILED")
        self.assertIn("ran out of time", rig.answers[-1][1]["Reason"])
        self.assertEqual(rig.answers[-1][1]["PhysicalResourceId"], "failed-create|r")  # stuck before UpdateWebACL
        release.set()
        done.join(5)
        self.assertEqual(len(rig.answers), 1)  # the late result is not sent again
        self.assertEqual(rig.ops("UpdateWebACL"), [])  # and no write after the FAILED answer
        self.assertNotIn(NAME, rig.rules())

    def test_watchdog_waits_for_a_write_that_runs(self):
        rig = Rig()
        release, writing, closing, answered = (threading.Event() for _ in range(4))
        client = rig.waf.client("eu-west-1")
        real = client.update_web_acl

        def slow(**kw):  # an UpdateWebACL that runs when the watchdog fires
            writing.set()
            release.wait(10)
            return real(**kw)

        client.update_web_acl = slow
        close = wr.WebAclRule.close

        def watch_close(rule):
            closing.set()
            close(rule)

        def put(url, body):
            rig.answers.append((url, json.loads(body), len(body)))
            answered.set()

        with mock.patch.object(wr.WebAclRule, "close", watch_close):
            done = threading.Thread(target=wr.Handler(rig.waf.client, put=put, sleep=rig.sleep).handle, args=(
                {"RequestType": "Create", "ResponseURL": "https://x.example/r", "RequestId": "r",
                 "ResourceProperties": Rig.props()},
                type("Ctx", (), {"get_remaining_time_in_millis": lambda self: wr.WATCHDOG_MS + 200})()))
            done.start()
            self.assertTrue(writing.wait(5))
            self.assertTrue(closing.wait(5))
            self.assertFalse(answered.wait(0.5))  # no answer while the write runs
            release.set()
            done.join(5)
            self.assertTrue(answered.wait(5))
        self.assertEqual(len(rig.answers), 1)
        self.assertEqual(len(rig.ops("UpdateWebACL")), 1)
        self.assertIn(NAME, rig.rules())
        got = rig.answers[-1][1]
        if got["Status"] == "FAILED":  # the Delete of the rollback removes the rule
            self.assertEqual(got["PhysicalResourceId"], f"{ACL}|{NAME}")

    def test_put_response_sends_an_empty_content_type(self):
        seen = {}

        class H(http.server.BaseHTTPRequestHandler):
            def do_PUT(self):
                seen["headers"] = {k.lower(): v for k, v in self.headers.items()}
                seen["body"] = self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.handle_request)
        t.start()
        wr.put_response(f"http://127.0.0.1:{srv.server_address[1]}/answer?X-Amz-Signature=1", b'{"Status":"SUCCESS"}')
        t.join(5)
        srv.server_close()
        self.assertEqual(seen["headers"].get("content-type"), "")
        self.assertEqual(seen["body"], b'{"Status":"SUCCESS"}')


def attach_policy(web_acl_arn, region="eu-west-1", scope="regional"):
    """policy(operation, ARN) of the web ACL statements of AttachRole in target.yaml, as IAM applies
    it for a stack whose WebAclArn is web_acl_arn."""
    with open(os.path.join(ROOT, "target.yaml"), encoding="utf-8") as f:
        text = f.read()
    role = text[text.index("  AttachRole:"):text.index("  AttachFunction:")]
    stmts = {"GetWebACL": role[role.index("Sid: ReadWebAcl"):role.index("Sid: UpdateWebAcl")],
             "UpdateWebACL": role[role.index("Sid: UpdateWebAcl"):]}

    def patterns(stmt):
        out = [s.replace("${AWS::Partition}", "aws").replace("${AWS::Region}", region)
               .replace("${AWS::AccountId}", ACCOUNT).replace("${ScopeName}", scope)
               for s in re.findall(r'"(arn:[^"]+)"', stmt)]
        return out + ([web_acl_arn] if "!Ref WebAclArn" in stmt else [])

    allowed = {op: patterns(stmt) for op, stmt in stmts.items()}
    return lambda op, arn: any(fnmatch.fnmatchcase(arn, p) for p in allowed[op])


class Permissions(unittest.TestCase):
    """The fake applies the AttachRole policy of target.yaml that is in force at each event."""

    def test_new_web_acl_removes_the_rule_from_the_old_one(self):
        rig = Rig(acls=(ACL, ACL2))
        rig.waf.policy = attach_policy(ACL)
        self.assertEqual(rig.run("Create")["Status"], "SUCCESS")
        # CloudFormation updates the role first (now for ACL2), then the custom resource, then it
        # sends the Delete for the old ID in the cleanup phase, with the role as it is now
        rig.waf.policy = attach_policy(ACL2)
        answer = rig.run("Update", Rig.props(acl=ACL2), physical=f"{ACL}|{NAME}", old=Rig.props())
        self.assertEqual((answer["Status"], answer["PhysicalResourceId"]), ("SUCCESS", f"{ACL2}|{NAME}"))
        self.assertEqual(rig.run("Delete", Rig.props(), physical=f"{ACL}|{NAME}")["Status"], "SUCCESS")
        self.assertNotIn(NAME, rig.rules(ACL))
        self.assertIn(NAME, rig.rules(ACL2))
        # a rollback the other way round
        rig.waf.policy = attach_policy(ACL)
        self.assertEqual(rig.run("Update", Rig.props(), physical=f"{ACL2}|{NAME}", old=Rig.props(acl=ACL2))["Status"],
                         "SUCCESS")
        self.assertEqual(rig.run("Delete", Rig.props(acl=ACL2), physical=f"{ACL2}|{NAME}")["Status"], "SUCCESS")
        self.assertIn(NAME, rig.rules(ACL))
        self.assertNotIn(NAME, rig.rules(ACL2))

    def test_policy_stays_in_this_account_region_and_scope(self):
        allowed = attach_policy(ACL)
        for op in ("GetWebACL", "UpdateWebACL"):
            self.assertTrue(allowed(op, ACL2), op)
            self.assertFalse(allowed(op, OTHER_ACL), op)
            self.assertFalse(allowed(op, ACL.replace("eu-west-1", "eu-central-1")), op)
            self.assertFalse(allowed(op, CF_ACL), op)


class RealModel(unittest.TestCase):
    """unknown_fields() with the real botocore model, when botocore is installed."""

    def setUp(self):
        try:
            import botocore.loaders
            import botocore.model
        except ImportError:
            self.skipTest("botocore is not installed")
        data = botocore.loaders.Loader().load_service_model("wafv2", "service-2")
        self.shape = botocore.model.ServiceModel(data, "wafv2").shape_for("WebACL")

    def test_paths(self):
        raw = {"Name": "site", "Id": "acl-id", "ARN": ACL, "DefaultAction": {"Allow": {}},
               "VisibilityConfig": vis("site"), "Rules": [rate_rule()],
               "CustomResponseBodies": {"denied": {"ContentType": "TEXT_PLAIN", "Content": "denied"}}}
        self.assertEqual(wr.unknown_fields(raw, self.shape), [])
        raw["Rules"][0]["Statement"]["RateBasedStatement"]["FutureNested"] = 1
        raw["CustomResponseBodies"]["denied"]["FutureBody"] = 1
        self.assertEqual(wr.unknown_fields(raw, self.shape), [
            "Rules[0].Statement.RateBasedStatement.FutureNested", "CustomResponseBodies.denied.FutureBody"])


class Model(unittest.TestCase):
    def test_update_fields_come_from_the_model(self):
        """write() sends what the model of UpdateWebACL takes, and nothing read-only."""
        waf = FakeWAF()
        waf.add_web_acl(ACL, full_web_acl())
        rule = wr.WebAclRule(waf.client)
        acl = wr.parse(ACL, "webacl", "WebAclArn")
        got, unknown = rule.read(acl)
        self.assertEqual(unknown, [])
        rule.write(acl, got, copy.deepcopy(got["WebACL"]["Rules"]))
        sent = waf.web_acl_updates[-1]
        self.assertFalse(set(sent) & fakes.READ_ONLY)
        self.assertEqual(set(sent), set(fakes.UPDATE_WEB_ACL_MEMBERS))


if __name__ == "__main__":
    unittest.main()
