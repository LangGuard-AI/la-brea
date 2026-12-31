"""The templates and the code agree (text checks: the standard library has no YAML parser)."""

import os
import re
import unittest

import webacl_rule
from helpers import ROOT, app


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


def sections(text):
    """{top-level key: {second-level key: its block of text}} of a CloudFormation YAML template."""
    out, top, key = {}, None, None
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z]+):", line)
        if m:
            top, key = m.group(1), None
            out[top] = {}
            continue
        m = re.match(r"^  ([A-Za-z0-9]+):", line)
        if top and m:
            key = m.group(1)
            out[top][key] = ""
        if top and key:
            out[top][key] += line + "\n"
    return out


def value(block, field):
    """The value of a field of a block, as text (the first match)."""
    m = re.search(rf"^\s+{field}: (.*)$", block, re.M)
    return m.group(1).strip() if m else None


TEMPLATE, TARGET = read("template.yaml"), read("target.yaml")
MAIN, TGT = sections(TEMPLATE), sections(TARGET)
GUIDE = "https://labrea.langguard.ai/auto-blocking/aws-waf/"
WEB_ACL_PATTERN = r"^$|^arn:aws[a-zA-Z-]*:wafv2:[a-z0-9-]+:[0-9]{12}:(regional|global)/webacl/[^/]+/[^/]+$"


def pattern(block):
    return value(block, "AllowedPattern").strip('"').replace("\\\\", "\\")


class Main(unittest.TestCase):
    def test_parameters(self):
        self.assertEqual(list(MAIN["Parameters"]), [
            "NamePrefix", "RuleAction", "BlockWhich", "MinConfidence", "AllowList", "MaxAddresses", "AlarmTopicArn",
            "NoRequestMinutes", "Regional", "WebAclArn", "CreateWebAcl", "RulePriority", "ExtraIPSetArns"])
        p = MAIN["Parameters"]
        self.assertEqual(value(p["Regional"], "Default"), '"true"')
        self.assertEqual(value(p["CreateWebAcl"], "Default"), '"false"')
        self.assertEqual(value(p["RulePriority"], "Type"), "Number")
        self.assertEqual(value(p["RulePriority"], "MinValue"), "0")
        self.assertEqual(value(p["ExtraIPSetArns"], "Default"), '""')
        self.assertEqual(pattern(p["WebAclArn"]), WEB_ACL_PATTERN)
        self.assertNotIn("WafScope", TEMPLATE)

    def test_description_links_the_guide(self):
        self.assertIn(GUIDE, TEMPLATE[:TEMPLATE.index("\nParameters:")])

    def test_extra_ip_set_pattern(self):
        rx = re.compile(pattern(MAIN["Parameters"]["ExtraIPSetArns"]))
        cf4 = "arn:aws:wafv2:us-east-1:111122223333:global/ipset/labrea-ipv4/a1"
        cf6 = "arn:aws:wafv2:us-east-1:111122223333:global/ipset/labrea-ipv6/a2"
        reg = "arn:aws:wafv2:eu-west-1:111122223333:regional/ipset/x/a3"
        for good in ("", cf4, f"{cf4},{cf6}", f"{cf4},{cf6},{reg}"):
            self.assertTrue(rx.match(good), good)
        for bad in (f"{cf4}, {cf6}", f"{cf4},", cf4.replace("/ipset/", "/rulegroup/"), "nope", f"{cf4},,{cf6}"):
            self.assertFalse(rx.match(bad), bad)
        for good in (cf4, reg):
            app.parse_ip_set(good)  # the receiver reads what the template lets in

    def test_rules(self):
        rules = MAIN["Rules"]
        self.assertEqual(set(rules), {"NeedsATarget", "OneWebAcl"})
        self.assertIn('RuleCondition: !Equals [!Ref Regional, "false"]', rules["NeedsATarget"])
        self.assertIn('!Not [!Equals [!Ref ExtraIPSetArns, ""]]', rules["NeedsATarget"])
        self.assertIn("!Equals [!Ref WebAclArn, \"\"]", rules["NeedsATarget"])
        self.assertIn('RuleCondition: !Equals [!Ref CreateWebAcl, "true"]', rules["OneWebAcl"])
        self.assertIn('Assert: !Equals [!Ref WebAclArn, ""]', rules["OneWebAcl"])

    def test_conditions(self):
        self.assertEqual(set(MAIN["Conditions"]), {"HasTopic", "IsRegional", "HasExtra", "HasRegionalWebAcl"})

    def test_regional_target_is_the_nested_target_template(self):
        stack = MAIN["Resources"]["RegionalTarget"]
        self.assertIn("Type: AWS::CloudFormation::Stack", stack)
        self.assertIn("Condition: IsRegional", stack)
        self.assertIn("TemplateURL: target.yaml", stack)
        params = dict(re.findall(r"^ {8}([A-Za-z]+): (.*)$", stack, re.M))
        self.assertEqual(params, {"NamePrefix": "!Ref NamePrefix", "Scope": "REGIONAL", "RuleAction": "!Ref RuleAction",
                                  "WebAclArn": "!Ref WebAclArn", "CreateWebAcl": "!Ref CreateWebAcl",
                                  "RulePriority": "!Ref RulePriority"})
        self.assertLessEqual(set(params), set(TGT["Parameters"]))

    def test_waf_resources_only_in_the_target(self):
        self.assertNotIn("AWS::WAFv2::", TEMPLATE)
        for kind in ("AWS::WAFv2::IPSet", "AWS::WAFv2::RuleGroup", "AWS::WAFv2::WebACL"):
            self.assertIn(kind, TARGET)

    def test_receiver_writes_only_its_ip_sets(self):
        role = MAIN["Resources"]["ReceiverRole"]
        stmt = role[role.index("Sid: IPSets"):role.index("Sid: Table")]
        self.assertEqual(re.findall(r"wafv2:\w+", role), ["wafv2:GetIPSet", "wafv2:UpdateIPSet"])
        self.assertNotIn('"*"', stmt)
        self.assertIn("!Split", stmt)

    def test_one_list_of_ip_sets(self):
        """The IAM resources, the environment and the IPSetArns output use the same list."""
        def expr(block, start):
            text = block[block.index(start):]
            lines = text.splitlines()[1:6]
            return [line.strip() for line in lines]

        env = expr(MAIN["Resources"]["ReceiverFunction"], "IP_SET_ARNS: !If")
        iam = expr(MAIN["Resources"]["ReceiverRole"], "- !If")
        out = expr(MAIN["Outputs"]["IPSetArns"], "Value: !If")
        self.assertEqual(env, iam)
        self.assertEqual(env, out)
        self.assertIn("${RegionalTarget.Outputs.IPv4SetArn},${RegionalTarget.Outputs.IPv6SetArn},${ExtraIPSetArns}",
                      " ".join(env))

    def test_collection_url_names_the_collection(self):
        url = value(MAIN["Outputs"]["CollectionUrl"], "Value")
        self.assertIn("${ReceiverUrl.FunctionUrl}" + app.COLLECTION.lstrip("/"), url)

    def test_environment_matches_the_handler(self):
        env = set(re.findall(r"^\s{10}([A-Z0-9_]+): ", TEMPLATE, re.M))
        used = set(re.findall(r'env(?:\.get)?[\[(]"([A-Z0-9_]+)"', read("src", "app.py")))
        self.assertEqual(env, used)
        self.assertIn("IP_SET_ARNS", env)

    def test_runtime(self):
        for line in ("Handler: app.handler", "Runtime: python3.13", "Architectures: [arm64]", "CodeUri: src/",
                     "AuthType: NONE", "Action: lambda:InvokeFunctionUrl", "FunctionUrlAuthType: NONE",
                     "Action: lambda:InvokeFunction", "InvokedViaFunctionUrl: true", "Schedule: rate(15 minutes)",
                     """Input: '{"sweep": true}'""", "AttributeName: expires", "PasswordLength: 48",
                     "ExcludePunctuation: true", f"Namespace: {app.NAMESPACE}", "MetricName: DroppedByCap",
                     "MetricName: SetFailures"):
            self.assertIn(line, TEMPLATE)

    def test_alarms(self):
        res = MAIN["Resources"]
        alarms = [k for k, v in res.items() if "Type: AWS::CloudWatch::Alarm" in v]
        self.assertEqual(alarms, ["ErrorsAlarm", "SetFailuresAlarm", "DroppedAlarm", "NoRequestsAlarm"])
        for name in alarms:
            self.assertIn("ActionsEnabled: !If [HasTopic, true, false]", res[name], name)
            self.assertIn('AlarmActions: !If [HasTopic, [!Ref AlarmTopicArn], !Ref "AWS::NoValue"]', res[name], name)

    def test_no_requests_alarm(self):
        """La Brea reads the collection when it has sent nothing for 15 minutes (pushAlive in
        internal/core/taxiipush.go), and the receiver counts each authenticated request: no data
        for NoRequestMinutes means that La Brea went silent. While the receiver fails, La Brea
        tries again after at most pushBackoffMax (30 minutes) and a push takes at most pushMax
        (2 minutes), so the smallest value must be past 32 minutes."""
        p = MAIN["Parameters"]["NoRequestMinutes"]
        self.assertEqual([value(p, k) for k in ("Type", "Default", "MinValue", "MaxValue")], ["Number", "60", "35", "1440"])
        self.assertGreater(int(value(p, "MinValue")), 30 + 2)  # La Brea's backoff never alarms
        self.assertLessEqual(int(value(p, "MaxValue")) * 60, 86400)  # CloudWatch: periods x period <= a day
        alarm = MAIN["Resources"]["NoRequestsAlarm"]
        for line in (f"Namespace: {app.NAMESPACE}", "MetricName: AuthenticatedRequests", "Value: !Ref NamePrefix",
                     "Statistic: Sum", "Period: 60", "EvaluationPeriods: !Ref NoRequestMinutes", "Threshold: 1",
                     "ComparisonOperator: LessThanThreshold", "TreatMissingData: breaching"):
            self.assertIn(line, alarm)
        self.assertNotIn("DatapointsToAlarm", alarm)  # every minute of the time without a request
        self.assertIn("self.emf(AuthenticatedRequests=1)", read("src", "app.py"))

    def test_outputs(self):
        out = MAIN["Outputs"]
        self.assertEqual(list(out), ["CollectionUrl", "TokenSecretArn", "TokenCommand", "RuleGroupArn", "IPv4SetArn",
                                     "IPv6SetArn", "WebAclArn", "IPSetArns"])
        for name in ("RuleGroupArn", "IPv4SetArn", "IPv6SetArn"):
            self.assertIn("Condition: IsRegional", out[name])
            self.assertIn(f"!GetAtt RegionalTarget.Outputs.{name}", out[name])
        self.assertIn("Condition: HasRegionalWebAcl", out["WebAclArn"])
        self.assertIn("!GetAtt RegionalTarget.Outputs.WebAclArn", out["WebAclArn"])


class Target(unittest.TestCase):
    def test_parameters(self):
        p = TGT["Parameters"]
        self.assertEqual(list(p), ["NamePrefix", "Scope", "RuleAction", "WebAclArn", "CreateWebAcl", "RulePriority"])
        self.assertEqual(value(p["Scope"], "Default"), "REGIONAL")
        self.assertEqual(value(p["Scope"], "AllowedValues"), "[REGIONAL, CLOUDFRONT]")
        self.assertEqual(value(p["RuleAction"], "Default"), "COUNT")
        self.assertEqual(value(p["WebAclArn"], "Default"), '""')
        self.assertEqual(pattern(p["WebAclArn"]), WEB_ACL_PATTERN)
        self.assertEqual(value(p["CreateWebAcl"], "Default"), '"false"')
        self.assertEqual(value(p["RulePriority"], "Type"), "Number")
        self.assertEqual(value(p["RulePriority"], "MinValue"), "0")
        self.assertEqual(pattern(p["NamePrefix"]), pattern(MAIN["Parameters"]["NamePrefix"]))

    def test_web_acl_pattern_and_the_function_agree(self):
        rx = re.compile(WEB_ACL_PATTERN)
        for arn in ("arn:aws:wafv2:eu-west-1:111122223333:regional/webacl/site/1",
                    "arn:aws:wafv2:us-east-1:111122223333:global/webacl/site/2",
                    "arn:aws-us-gov:wafv2:us-gov-west-1:111122223333:regional/webacl/site/3"):
            self.assertTrue(rx.match(arn))
            webacl_rule.parse(arn, "webacl", "WebAclArn")

    def test_rules(self):
        rules = TGT["Rules"]
        self.assertEqual(set(rules), {"CloudFrontInUsEast1", "OneWebAcl"})
        cf = rules["CloudFrontInUsEast1"]
        self.assertIn("RuleCondition: !Equals [!Ref Scope, CLOUDFRONT]", cf)
        self.assertIn('Assert: !Equals [!Ref "AWS::Region", us-east-1]', cf)
        self.assertRegex(value(cf, "AssertDescription"), r"AWS WAF keeps .*CloudFront in us-east-1")
        self.assertIn('Assert: !Equals [!Ref WebAclArn, ""]', rules["OneWebAcl"])

    def test_conditions(self):
        self.assertEqual(set(TGT["Conditions"]), {"IsBlock", "IsCloudFront", "AttachToWebAcl", "MakeWebAcl",
                                                  "HasWebAcl"})

    def test_ip_sets_and_rule_group(self):
        r = TGT["Resources"]
        for res, name, version in (("IPv4Set", "ipv4", "IPV4"), ("IPv6Set", "ipv6", "IPV6")):
            self.assertIn(f'Name: !Sub "${{NamePrefix}}-{name}"', r[res])
            self.assertIn("Scope: !Ref Scope", r[res])
            self.assertIn(f"IPAddressVersion: {version}", r[res])
            self.assertNotIn("Condition:", r[res])
        self.assertIn('Name: !Sub "${NamePrefix}-feed"', r["RuleGroup"])
        self.assertIn("Capacity: 2", r["RuleGroup"])
        self.assertEqual(r["RuleGroup"].count("Action: !If [IsBlock, {Block: {}}, {Count: {}}]"), 2)

    def test_created_web_acl(self):
        acl = TGT["Resources"]["WebACL"]
        for line in ("Condition: MakeWebAcl", 'Name: !Sub "${NamePrefix}-web-acl"', "Scope: !Ref Scope",
                     "Allow: {}", "Priority: 0", "None: {}", "Arn: !GetAtt RuleGroup.Arn",
                     'MetricName: !Sub "${NamePrefix}-feed"'):
            self.assertIn(line, acl)
        self.assertNotIn("AWS::WAFv2::WebACLAssociation", TARGET)

    def test_custom_resource(self):
        r = TGT["Resources"]
        for res in ("AttachLogs", "AttachRole", "AttachFunction", "WebAclRule"):
            self.assertIn("Condition: AttachToWebAcl", r[res], res)
        cr = r["WebAclRule"]
        self.assertIn("Type: Custom::WebAclRule", cr)
        props = set(re.findall(r"^ {6}([A-Za-z]+):", cr, re.M))
        self.assertEqual(props, {"ServiceToken", "ServiceTimeout", "WebAclArn", "RuleGroupArn", "RuleName", "Priority"})
        src = read("src", "webacl_rule.py")
        for prop in ("WebAclArn", "RuleGroupArn", "RuleName", "Priority"):
            self.assertIn(f'props.get("{prop}"', src)
        fn = r["AttachFunction"]
        self.assertIn("Handler: webacl_rule.handler", fn)
        self.assertIn("CodeUri: src/", fn)
        timeout = int(value(fn, "Timeout"))
        self.assertGreater(timeout * 1000, webacl_rule.SAFETY_MS + webacl_rule.WATCHDOG_MS)
        # time for the first try and one more: a try starts only when TRY_MS + SAFETY_MS is left
        self.assertGreaterEqual(timeout * 1000, 2 * webacl_rule.TRY_MS + webacl_rule.SAFETY_MS)
        # Lambda does not run a timed-out event again, also not the first one
        self.assertIn("EventInvokeConfig:", fn)
        self.assertEqual(value(fn, "MaximumRetryAttempts"), "0")
        self.assertEqual(value(cr, "DependsOn"), "AttachFunctionEventInvokeConfig")
        self.assertGreater(int(value(cr, "ServiceTimeout").split()[0]), timeout)

    def test_attach_role_is_scoped(self):
        role = TGT["Resources"]["AttachRole"]
        self.assertEqual(sorted(set(re.findall(r"wafv2:\w+", role))), ["wafv2:GetWebACL", "wafv2:UpdateWebACL"])
        # the web ACLs of this account, region and scope: also the old one after a WebAclArn change
        webacls = '"arn:${AWS::Partition}:wafv2:${AWS::Region}:${AWS::AccountId}:${ScopeName}/webacl/*"'
        read_stmt = role[role.index("Sid: ReadWebAcl"):role.index("Sid: UpdateWebAcl")]
        self.assertIn(webacls, read_stmt)
        update = role[role.index("Sid: UpdateWebAcl"):]
        self.assertIn(webacls, update)
        self.assertNotIn("!Ref WebAclArn", role)
        kinds = re.findall(r'"arn:\$\{AWS::Partition\}:wafv2:\$\{AWS::Region\}:\*:\$\{ScopeName\}/([a-z]+)/\*"', update)
        self.assertEqual(sorted(kinds), ["ipset", "managedruleset", "regexpatternset", "rulegroup"])
        self.assertEqual(role.count("ScopeName: !If [IsCloudFront, global, regional]"), 6)
        self.assertEqual(role.count("/webacl/*"), 2)
        self.assertNotRegex(role, r"Resource: ['\"]?\*")

    def test_outputs(self):
        out = TGT["Outputs"]
        self.assertEqual(list(out), ["IPv4SetArn", "IPv6SetArn", "RuleGroupArn", "WebAclArn"])
        self.assertIn("Condition: HasWebAcl", out["WebAclArn"])
        self.assertIn("!If [MakeWebAcl, !GetAtt WebACL.Arn, !Ref WebAclArn]", out["WebAclArn"])

    def test_description_links_the_guide(self):
        self.assertIn(GUIDE, TARGET[:TARGET.index("\nParameters:")])


if __name__ == "__main__":
    unittest.main()
