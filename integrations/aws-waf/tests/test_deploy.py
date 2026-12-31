"""deploy.sh with a stub aws command first on PATH: the calls it makes, in order. No AWS access."""

import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest

from helpers import ACCOUNT, ROOT

DEPLOY = os.path.join(ROOT, "deploy.sh")
BASH = shutil.which("bash")

# The stub keeps the stacks in a JSON file and logs each call (its argv) as a JSON line.
STUB = textwrap.dedent('''\
    #!/usr/bin/env python3
    import json, os, re, sys

    STATE, LOG = os.environ["STUB_STATE"], os.environ["STUB_LOG"]
    args = sys.argv[1:]
    with open(LOG, "a") as f:
        f.write(json.dumps(args) + "\\n")
    with open(STATE) as f:
        st = json.load(f)

    def opt(name, default=None):
        return args[args.index(name) + 1] if name in args else default

    def save():
        with open(STATE, "w") as f:
            json.dump(st, f)

    def key():
        return opt("--region") + "/" + opt("--stack-name")

    def missing():
        sys.stderr.write("An error occurred (ValidationError) when calling the DescribeStacks operation: "
                         "Stack with id %s does not exist\\n" % opt("--stack-name"))
        sys.exit(254)

    def outputs(region, name, p):
        acct, prefix = st["account"], p.get("NamePrefix", "labrea")
        made = p.get("CreateWebAcl") == "true"
        if name.endswith("-cloudfront"):
            out = {"IPv4SetArn": "arn:aws:wafv2:%s:%s:global/ipset/%s-ipv4/cf4" % (region, acct, prefix),
                   "IPv6SetArn": "arn:aws:wafv2:%s:%s:global/ipset/%s-ipv6/cf6" % (region, acct, prefix),
                   "RuleGroupArn": "arn:aws:wafv2:%s:%s:global/rulegroup/%s-feed/cfrg" % (region, acct, prefix)}
            if p.get("WebAclArn") or made:
                out["WebAclArn"] = p.get("WebAclArn") or "arn:aws:wafv2:%s:%s:global/webacl/%s-web-acl/w" % (
                    region, acct, prefix)
            return out
        out = {"CollectionUrl": "https://abc.lambda-url.%s.on.aws/taxii2/labrea/collections/x/" % region,
               "TokenCommand": "aws secretsmanager get-secret-value --region %s --secret-id s" % region}
        sets = []
        if p.get("Regional", "true") != "false":
            out["RuleGroupArn"] = "arn:aws:wafv2:%s:%s:regional/rulegroup/%s-feed/rg" % (region, acct, prefix)
            sets = ["arn:aws:wafv2:%s:%s:regional/ipset/%s-ipv%d/r%d" % (region, acct, prefix, v, v) for v in (4, 6)]
            if p.get("WebAclArn") or made:
                out["WebAclArn"] = p.get("WebAclArn") or "arn:aws:wafv2:%s:%s:regional/webacl/%s-web-acl/w" % (
                    region, acct, prefix)
        out["IPSetArns"] = ",".join(sets + [a for a in p.get("ExtraIPSetArns", "").split(",") if a])
        return out

    cmd = args[:2]
    if cmd == ["sts", "get-caller-identity"]:
        print(st["account"])
    elif cmd == ["configure", "get"]:
        sys.exit(1)
    elif args[0] == "s3api":
        if args[1] == "head-bucket":
            sys.exit(0 if opt("--bucket") in st["buckets"] else 254)
        if args[1] == "create-bucket":
            st["buckets"].append(opt("--bucket"))
            save()
    elif cmd == ["cloudformation", "package"]:
        with open(opt("--output-template-file"), "w") as f:
            f.write("packaged " + opt("--template-file"))
    elif cmd == ["cloudformation", "deploy"]:
        k = key()
        if k in st.get("deploy_fails", []):
            sys.stderr.write("Failed to create/update the stack\\n")
            sys.exit(255)
        old = st["stacks"].get(k)
        if old and old.get("status") not in ("CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"):
            sys.stderr.write("An error occurred (ValidationError) when calling the CreateChangeSet operation: "
                             "Stack:%s is in %s state and can not be updated.\\n" % (k, old["status"]))
            sys.exit(255)
        stack = st["stacks"].setdefault(k, {"params": {}})
        for flag, into in (("--parameter-overrides", "params"), ("--tags", "tags")):
            if flag in args:
                for kv in args[args.index(flag) + 1:]:
                    if kv.startswith("--"):
                        break
                    n, _, v = kv.partition("=")
                    stack.setdefault(into, {})[n] = v
        stack["status"] = "UPDATE_COMPLETE" if "outputs" in stack else "CREATE_COMPLETE"
        stack["outputs"] = outputs(opt("--region"), opt("--stack-name"), stack["params"])
        save()
    elif cmd == ["cloudformation", "describe-stacks"]:
        stack = st["stacks"].get(key())
        if stack is None:
            missing()
        q = opt("--query")
        m = re.fullmatch(r"Stacks\\[0\\]\\.(Outputs|Parameters)\\[\\?(?:OutputKey|ParameterKey)=='(\\w+)'\\]\\.(?:OutputValue|ParameterValue)", q)
        t = re.fullmatch(r"Stacks\\[0\\]\\.Tags\\[\\?Key=='([\\w:]+)'\\]\\.Value", q)
        if q == "Stacks[0].StackStatus":
            print(stack["status"])
        elif m:
            print(stack["outputs" if m.group(1) == "Outputs" else "params"].get(m.group(2), ""))
        elif t:
            print(stack.get("tags", {}).get(t.group(1), ""))
        elif q == "Stacks[0].Parameters[].[ParameterKey,ParameterValue]":
            for k, v in stack["params"].items():
                print("%s\\t%s" % (k, v))
        elif q == "Stacks[0].Outputs[].[OutputKey,OutputValue]":
            for k, v in sorted(stack.get("outputs", {}).items()):
                print("|  %s  |  %s  |" % (k, v))
        else:
            sys.exit("stub: unknown query " + q)
    elif cmd == ["cloudformation", "delete-stack"]:
        k = key()
        if k in st.get("delete_fails", []):
            st["stacks"][k]["status"] = "DELETE_FAILED"
        else:
            st["stacks"].pop(k, None)
        save()
    elif cmd == ["cloudformation", "wait"]:
        if key() in st["stacks"]:
            sys.stderr.write("Waiter StackDeleteComplete failed: Waiter encountered a terminal failure state\\n")
            sys.exit(255)
    elif cmd == ["cloudformation", "describe-stack-events"]:
        print("WebACL\\tAWS WAF couldn't perform the operation because your resource is being used by another resource.")
    else:
        sys.exit("stub: unknown command " + " ".join(args))
''')


@unittest.skipIf(BASH is None, "bash is not installed")
class Deploy(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        stub = os.path.join(self.dir, "aws")
        with open(stub, "w") as f:
            f.write(STUB)
        os.chmod(stub, 0o755)
        self.state, self.log = os.path.join(self.dir, "state.json"), os.path.join(self.dir, "log.jsonl")
        self.write_state({"account": ACCOUNT, "buckets": [], "stacks": {}})

    def write_state(self, st):
        with open(self.state, "w") as f:
            json.dump(st, f)

    def read_state(self):
        with open(self.state) as f:
            return json.load(f)

    def add_stack(self, key, params, status="CREATE_COMPLETE", outputs=None, tags=None):
        st = self.read_state()
        st["stacks"][key] = {"params": params, "status": status, "outputs": outputs or {}, "tags": tags or {}}
        self.write_state(st)

    def cf_outputs(self, prefix="labrea"):
        v4, v6 = self.cf_arns(prefix).split(",")
        return {"IPv4SetArn": v4, "IPv6SetArn": v6,
                "RuleGroupArn": f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/rulegroup/{prefix}-feed/cfrg"}

    def tags_of(self, region, stack):
        """The --tags of each cloudformation deploy of the stack."""
        out = []
        for a in self.ops("cloudformation", "deploy"):
            if (a[a.index("--region") + 1], a[a.index("--stack-name") + 1]) == (region, stack):
                out.append(a[a.index("--tags") + 1:] if "--tags" in a else [])
        return out

    def run_deploy(self, *args, ok=True):
        open(self.log, "w").close()
        env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
        env.update(PATH=self.dir + os.pathsep + env.get("PATH", "/usr/bin:/bin"), STUB_STATE=self.state,
                   STUB_LOG=self.log)
        p = subprocess.run([BASH, DEPLOY, *args], env=env, capture_output=True, text=True, timeout=60)
        if ok and p.returncode != 0:
            self.fail(f"deploy.sh {' '.join(args)}: exit {p.returncode}\n{p.stdout}\n{p.stderr}")
        if not ok:
            self.assertNotEqual(p.returncode, 0, p.stdout)
        with open(self.log) as f:
            self.calls = [json.loads(line) for line in f]
        return p

    def deploys(self):
        """(region, stack, {parameter: value}) of each cloudformation deploy, in order."""
        out = []
        for a in self.calls:
            if a[:2] == ["cloudformation", "deploy"]:
                params = {}
                if "--parameter-overrides" in a:
                    for kv in a[a.index("--parameter-overrides") + 1:]:
                        if kv.startswith("--"):
                            break
                        params[kv.partition("=")[0]] = kv.partition("=")[2]
                out.append((a[a.index("--region") + 1], a[a.index("--stack-name") + 1], params))
        return out

    def ops(self, *prefix):
        return [a for a in self.calls if a[:len(prefix)] == list(prefix)]

    def cf_arns(self, prefix="labrea"):
        return (f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/ipset/{prefix}-ipv4/cf4,"
                f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/ipset/{prefix}-ipv6/cf6")

    # -- tests

    def test_syntax(self):
        subprocess.run([BASH, "-n", DEPLOY], check=True)

    def test_help(self):
        p = self.run_deploy("--help")
        self.assertIn("--cloudfront | --no-cloudfront", p.stdout)
        self.assertIn("CloudFrontWebAclArn", p.stdout)
        self.assertIn("https://labrea.langguard.ai/auto-blocking/aws-waf/", p.stdout)
        self.assertEqual(self.calls, [])

    def test_first_deploy_regional_only(self):
        p = self.run_deploy("--region", "eu-west-1")
        self.assertEqual(self.deploys(), [("eu-west-1", "labrea-waf", {})])
        bucket = f"labrea-artifacts-{ACCOUNT}-eu-west-1"
        create = self.ops("s3api", "create-bucket")
        self.assertEqual(len(create), 1)
        self.assertIn("LocationConstraint=eu-west-1", create[0])
        for op in ("put-public-access-block", "put-bucket-ownership-controls", "put-bucket-encryption",
                   "put-bucket-policy"):
            self.assertEqual([a[a.index("--bucket") + 1] for a in self.ops("s3api", op)], [bucket], op)
        policy = self.ops("s3api", "put-bucket-policy")[0]
        self.assertIn("aws:SecureTransport", policy[policy.index("--policy") + 1])
        head = self.ops("s3api", "head-bucket")[0]
        self.assertEqual(head[head.index("--expected-bucket-owner") + 1], ACCOUNT)
        package = self.ops("cloudformation", "package")
        self.assertEqual(len(package), 1)
        self.assertTrue(package[0][package[0].index("--template-file") + 1].endswith("/template.yaml"))
        self.assertIn("add rule group", p.stdout)
        self.assertIn("--stack labrea-waf --region eu-west-1 RuleAction=BLOCK", p.stdout)
        self.assertIn("--stack labrea-waf --region eu-west-1 --cloudfront", p.stdout)
        self.assertNotIn("us-east-1", " ".join(" ".join(a) for a in self.calls if a[0] == "s3api"))

    def test_next_steps_follow_the_rule_action(self):
        def step4(p):
            return p.stdout.split("Next steps")[1].split("  4. ")[1]

        again = "--stack labrea-waf --region eu-west-1"
        p = self.run_deploy("--region", "eu-west-1")
        self.assertIn("The rule groups count (RuleAction=COUNT)", step4(p))
        self.assertIn(f"{again} RuleAction=BLOCK\n", step4(p))
        self.assertNotIn("RuleAction=COUNT\n", step4(p))
        for args in (("RuleAction=BLOCK",), ()):  # a value not given stays as it is
            p = self.run_deploy("--region", "eu-west-1", *args)
            self.assertIn("The rule groups block (RuleAction=BLOCK)", step4(p), args)
            self.assertIn(f"{again} RuleAction=COUNT\n", step4(p), args)
            self.assertNotIn("RuleAction=BLOCK\n", step4(p), args)
        # a new CloudFront target starts with COUNT: the targets differ
        p = self.run_deploy("--region", "eu-west-1", "--cloudfront")
        self.assertIn("The regional rule group has RuleAction=BLOCK, and the CloudFront rule group has\n"
                      "     RuleAction=COUNT.", step4(p))
        self.assertIn(f"{again} RuleAction=COUNT\n", step4(p))
        self.assertIn(f"{again} RuleAction=BLOCK\n", step4(p))
        p = self.run_deploy("--region", "eu-west-1", "RuleAction=BLOCK")
        self.assertIn("The rule groups block (RuleAction=BLOCK)", step4(p))
        self.assertIn(f"{again} --no-cloudfront", step4(p))

    def test_next_steps_without_a_rule_group(self):
        p = self.run_deploy("--region", "eu-west-1", "Regional=false", f"ExtraIPSetArns={self.cf_arns()}")
        step = p.stdout.split("Next steps")[1].split("  4. ")[1]
        self.assertNotIn("RuleAction", step)
        self.assertIn("To change a value, run this script again", step)

    def test_cloudfront_first_then_main(self):
        p = self.run_deploy("--region", "eu-west-1", "--cloudfront", "CloudFrontCreateWebAcl=true",
                            "CloudFrontRulePriority=3", "RuleAction=BLOCK", "BlockWhich=all")
        self.assertEqual(self.deploys(), [
            ("us-east-1", "labrea-waf-cloudfront",
             {"Scope": "CLOUDFRONT", "CreateWebAcl": "true", "RulePriority": "3", "RuleAction": "BLOCK"}),
            ("eu-west-1", "labrea-waf", {"RuleAction": "BLOCK", "BlockWhich": "all", "ExtraIPSetArns": self.cf_arns()}),
        ])
        packages = [(a[a.index("--region") + 1], os.path.basename(a[a.index("--template-file") + 1]),
                     a[a.index("--s3-bucket") + 1]) for a in self.ops("cloudformation", "package")]
        self.assertEqual(packages, [("us-east-1", "target.yaml", f"labrea-artifacts-{ACCOUNT}-us-east-1"),
                                    ("eu-west-1", "template.yaml", f"labrea-artifacts-{ACCOUNT}-eu-west-1")])
        us = [a for a in self.ops("s3api", "create-bucket") if "us-east-1" in a]
        self.assertEqual(len(us), 1)
        self.assertNotIn("--create-bucket-configuration", us[0])  # us-east-1 takes no LocationConstraint
        self.assertIn("the stack made web ACL", p.stdout)
        self.assertIn("CloudFront (us-east-1, stack labrea-waf-cloudfront)", p.stdout)
        self.assertIn("--no-cloudfront", p.stdout)

    def test_main_stack_in_us_east_1_with_cloudfront(self):
        self.run_deploy("--region", "us-east-1", "--cloudfront")
        self.assertEqual([d[:2] for d in self.deploys()], [("us-east-1", "labrea-waf-cloudfront"),
                                                           ("us-east-1", "labrea-waf")])
        self.assertEqual(len(self.ops("s3api", "create-bucket")), 1)  # one bucket for both

    def test_existing_cloudfront_target_is_updated_too(self):
        self.run_deploy("--region", "eu-west-1", "--cloudfront")
        self.run_deploy("--region", "eu-west-1", "RuleAction=BLOCK")
        self.assertEqual(self.deploys(), [
            ("us-east-1", "labrea-waf-cloudfront", {"Scope": "CLOUDFRONT", "RuleAction": "BLOCK"}),
            ("eu-west-1", "labrea-waf", {"RuleAction": "BLOCK", "ExtraIPSetArns": self.cf_arns()}),
        ])
        self.assertEqual(self.ops("s3api", "create-bucket"), [])

    def test_parameters_go_to_their_stack(self):
        acl = f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/webacl/site/1a2b"
        racl = f"arn:aws:wafv2:eu-west-1:{ACCOUNT}:regional/webacl/site/3c4d"
        self.run_deploy("--region", "eu-west-1", "--stack", "edge", "--cloudfront", f"CloudFrontWebAclArn={acl}",
                        f"WebAclArn={racl}", "RulePriority=7", "NamePrefix=edge", "MinConfidence=80")
        (r1, s1, cf), (r2, s2, main) = self.deploys()
        self.assertEqual((r1, s1, r2, s2), ("us-east-1", "edge-cloudfront", "eu-west-1", "edge"))
        self.assertEqual(cf, {"Scope": "CLOUDFRONT", "WebAclArn": acl, "NamePrefix": "edge"})
        self.assertEqual(main, {"WebAclArn": racl, "RulePriority": "7", "NamePrefix": "edge", "MinConfidence": "80",
                                "ExtraIPSetArns": self.cf_arns("edge")})
        buckets = {a[a.index("--s3-bucket") + 1] for a in self.ops("cloudformation", "package")}
        self.assertEqual(buckets, {f"edge-artifacts-{ACCOUNT}-us-east-1", f"edge-artifacts-{ACCOUNT}-eu-west-1"})

    def test_extra_ip_sets_merge_without_duplicates(self):
        other = f"arn:aws:wafv2:eu-central-1:{ACCOUNT}:regional/ipset/labrea-ipv4/o4"
        cf4 = self.cf_arns().split(",")[0]
        self.run_deploy("--region", "eu-west-1", "--cloudfront", f"ExtraIPSetArns={other},{cf4}")
        self.assertEqual(self.deploys()[1][2]["ExtraIPSetArns"], f"{other},{self.cf_arns()}")
        # later runs keep the other set: the stack's value is the base when none is given
        self.run_deploy("--region", "eu-west-1")
        self.assertEqual(self.deploys()[1][2]["ExtraIPSetArns"], f"{other},{self.cf_arns()}")
        self.run_deploy("--region", "eu-west-1", "--no-cloudfront")
        self.assertEqual(self.deploys(), [("eu-west-1", "labrea-waf", {"ExtraIPSetArns": other})])

    def test_regional_false_with_cloudfront(self):
        self.run_deploy("--region", "eu-west-1", "--cloudfront", "Regional=false")
        self.assertEqual(self.deploys()[1][2], {"Regional": "false", "ExtraIPSetArns": self.cf_arns()})

    def test_no_cloudfront_updates_the_main_stack_then_deletes_the_target(self):
        self.run_deploy("--region", "eu-west-1", "--cloudfront")
        p = self.run_deploy("--region", "eu-west-1", "--no-cloudfront")
        order = [a[:2] for a in self.calls if a[0] == "cloudformation" and a[1] in ("deploy", "delete-stack", "wait")]
        self.assertEqual(order, [["cloudformation", "deploy"], ["cloudformation", "delete-stack"],
                                 ["cloudformation", "wait"]])
        self.assertEqual(self.deploys(), [("eu-west-1", "labrea-waf", {"ExtraIPSetArns": ""})])
        delete = self.ops("cloudformation", "delete-stack")[0]
        self.assertEqual((delete[delete.index("--region") + 1], delete[delete.index("--stack-name") + 1]),
                         ("us-east-1", "labrea-waf-cloudfront"))
        self.assertNotIn("us-east-1/labrea-waf-cloudfront", self.read_state()["stacks"])
        self.assertIn("Deleted stack labrea-waf-cloudfront", p.stdout)
        self.assertIn("--cloudfront", p.stdout.split("Next steps")[1])

    def test_no_cloudfront_reports_a_failed_delete(self):
        self.run_deploy("--region", "eu-west-1", "--cloudfront", "CloudFrontCreateWebAcl=true")
        st = self.read_state()
        st["delete_fails"] = ["us-east-1/labrea-waf-cloudfront"]
        self.write_state(st)
        p = self.run_deploy("--region", "eu-west-1", "--no-cloudfront", ok=False)
        self.assertIn("could not delete stack labrea-waf-cloudfront in us-east-1", p.stderr)
        self.assertIn("being used by another resource", p.stderr)
        self.assertIn("remove the web ACL from the distribution", p.stderr)
        self.assertEqual(self.deploys(), [("eu-west-1", "labrea-waf", {"ExtraIPSetArns": ""})])  # done first

    def test_no_cloudfront_without_a_target(self):
        p = self.run_deploy("--region", "eu-west-1", "--no-cloudfront")
        self.assertIn("nothing to delete", p.stdout)
        self.assertEqual(self.ops("cloudformation", "delete-stack"), [])

    def test_no_cloudfront_when_the_target_stack_is_gone(self):
        # the target stack was deleted in the console: its IP sets stay in ExtraIPSetArns
        other = f"arn:aws:wafv2:eu-central-1:{ACCOUNT}:regional/ipset/labrea-ipv4/o4"
        self.add_stack("eu-west-1/labrea-waf", {"ExtraIPSetArns": f"{other},{self.cf_arns()}"})
        p = self.run_deploy("--region", "eu-west-1", "--no-cloudfront")
        self.assertEqual(self.deploys(), [("eu-west-1", "labrea-waf", {"ExtraIPSetArns": other})])
        self.assertIn(f"Removing the IP sets of the CloudFront target from ExtraIPSetArns: {self.cf_arns()}", p.stdout)
        self.assertIn("nothing to delete", p.stdout)
        self.assertEqual(self.ops("cloudformation", "delete-stack"), [])

    def test_no_cloudfront_when_the_target_stack_is_gone_uses_the_name_prefix(self):
        lab4 = self.cf_arns().split(",")[0]  # the name of another prefix: not this target's IP set
        self.add_stack("eu-west-1/labrea-waf", {"NamePrefix": "edge", "ExtraIPSetArns": f"{lab4},{self.cf_arns('edge')}"})
        p = self.run_deploy("--region", "eu-west-1", "--no-cloudfront")
        self.assertEqual(self.deploys(), [("eu-west-1", "labrea-waf", {"ExtraIPSetArns": lab4})])
        self.assertIn(self.cf_arns("edge"), p.stdout)

    def stale_arns(self, prefix="labrea"):
        """IP sets of an earlier CloudFront target: the names of cf_arns, other IDs."""
        return (f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/ipset/{prefix}-ipv4/old4,"
                f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/ipset/{prefix}-ipv6/old6")

    def test_cloudfront_when_the_target_stack_is_gone(self):
        # the target stack was deleted in the console, then --cloudfront makes it again
        other = f"arn:aws:wafv2:eu-central-1:{ACCOUNT}:regional/ipset/labrea-ipv4/o4"  # same name, other region
        self.add_stack("eu-west-1/labrea-waf", {"ExtraIPSetArns": f"{other},{self.stale_arns()}"})
        p = self.run_deploy("--region", "eu-west-1", "--cloudfront")
        self.assertEqual(self.deploys()[1], ("eu-west-1", "labrea-waf", {"ExtraIPSetArns": f"{other},{self.cf_arns()}"}))
        self.assertIn(f"that do not exist from ExtraIPSetArns: {self.stale_arns()}", p.stdout)
        # and --no-cloudfront after that removes the new ones
        self.run_deploy("--region", "eu-west-1", "--no-cloudfront")
        self.assertEqual(self.deploys(), [("eu-west-1", "labrea-waf", {"ExtraIPSetArns": other})])

    def test_stale_arns_go_when_the_target_exists(self):
        self.run_deploy("--region", "eu-west-1", "--cloudfront")
        old4, old6 = self.stale_arns().split(",")
        st = self.read_state()
        st["stacks"]["eu-west-1/labrea-waf"]["params"]["ExtraIPSetArns"] = f"{old4},{self.cf_arns()},{old6}"
        self.write_state(st)
        p = self.run_deploy("--region", "eu-west-1")  # no flag: the target is updated
        self.assertEqual(self.deploys()[1][2]["ExtraIPSetArns"], self.cf_arns())
        self.assertIn(self.stale_arns(), p.stdout)
        p = self.run_deploy("--region", "eu-west-1")
        self.assertNotIn("do not exist", p.stdout)
        st = self.read_state()
        st["stacks"]["eu-west-1/labrea-waf"]["params"]["ExtraIPSetArns"] = f"{old4},{self.cf_arns()},{old6}"
        self.write_state(st)
        self.run_deploy("--region", "eu-west-1", "--no-cloudfront")
        self.assertEqual(self.deploys(), [("eu-west-1", "labrea-waf", {"ExtraIPSetArns": ""})])

    def test_name_prefix_of_the_main_stack(self):
        self.add_stack("eu-west-1/labrea-waf", {"NamePrefix": "edge", "ExtraIPSetArns": ""})
        p = self.run_deploy("--region", "eu-west-1", "--cloudfront")
        self.assertEqual(self.deploys(), [
            ("us-east-1", "labrea-waf-cloudfront", {"Scope": "CLOUDFRONT", "NamePrefix": "edge"}),
            ("eu-west-1", "labrea-waf", {"ExtraIPSetArns": self.cf_arns("edge")}),
        ])
        buckets = {a[a.index("--s3-bucket") + 1] for a in self.ops("cloudformation", "package")}
        self.assertEqual(buckets, {f"edge-artifacts-{ACCOUNT}-us-east-1", f"edge-artifacts-{ACCOUNT}-eu-west-1"})
        self.assertIn("--stack labrea-waf --region eu-west-1 NamePrefix=edge RuleAction=BLOCK", p.stdout)
        # an existing target keeps its own NamePrefix: a new one would replace its resources
        self.run_deploy("--region", "eu-west-1", "RuleAction=BLOCK")
        self.assertEqual(self.deploys()[0], ("us-east-1", "labrea-waf-cloudfront",
                                             {"Scope": "CLOUDFRONT", "RuleAction": "BLOCK"}))
        self.assertEqual(self.ops("s3api", "create-bucket"), [])

    def test_a_failed_cloudfront_deploy_stops_before_the_main_stack(self):
        st = self.read_state()
        st["deploy_fails"] = ["us-east-1/labrea-waf-cloudfront"]
        self.write_state(st)
        self.run_deploy("--region", "eu-west-1", "--cloudfront", ok=False)
        self.assertEqual([d[1] for d in self.deploys()], ["labrea-waf-cloudfront"])

    def test_cloudfront_target_records_its_owner(self):
        self.run_deploy("--region", "eu-west-1", "--cloudfront")
        self.assertEqual(self.tags_of("us-east-1", "labrea-waf-cloudfront"), [["labrea:receiver=eu-west-1/labrea-waf"]])
        self.assertEqual(self.tags_of("eu-west-1", "labrea-waf"), [[]])

    def test_cloudfront_target_of_another_main_stack(self):
        self.run_deploy("--region", "eu-west-1", "--cloudfront")
        for flags in ([], ["--cloudfront"], ["--no-cloudfront"]):
            p = self.run_deploy("--region", "us-west-2", *flags, ok=False)
            self.assertIn("is the CloudFront target of the main stack eu-west-1/labrea-waf", p.stderr, flags)
            self.assertIn("another --stack name", p.stderr, flags)
            self.assertEqual(self.deploys(), [], flags)
            self.assertEqual(self.ops("cloudformation", "delete-stack"), [], flags)
        self.assertIn("us-east-1/labrea-waf-cloudfront", self.read_state()["stacks"])
        # another name in us-west-2 is a second receiver without a CloudFront target
        self.run_deploy("--region", "us-west-2", "--stack", "west")
        self.assertEqual(self.deploys(), [("us-west-2", "west", {})])

    def test_untagged_target_that_this_stack_writes(self):
        self.add_stack("us-east-1/labrea-waf-cloudfront", {"Scope": "CLOUDFRONT"}, outputs=self.cf_outputs())
        self.add_stack("eu-west-1/labrea-waf", {"ExtraIPSetArns": self.cf_arns()})
        self.run_deploy("--region", "eu-west-1", "RuleAction=BLOCK")
        self.assertEqual([d[:2] for d in self.deploys()], [("us-east-1", "labrea-waf-cloudfront"),
                                                           ("eu-west-1", "labrea-waf")])
        self.assertEqual(self.tags_of("us-east-1", "labrea-waf-cloudfront"), [["labrea:receiver=eu-west-1/labrea-waf"]])

    def test_untagged_target_that_this_stack_does_not_write(self):
        self.add_stack("us-east-1/labrea-waf-cloudfront", {"Scope": "CLOUDFRONT"}, outputs=self.cf_outputs())
        p = self.run_deploy("--region", "eu-west-1", ok=False)
        self.assertIn("has no tag labrea:receiver", p.stderr)
        self.assertEqual(self.deploys(), [])

    def test_failed_first_create_is_made_again(self):
        acl = f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/webacl/site/1a2b"
        self.add_stack("us-east-1/labrea-waf-cloudfront", {"Scope": "CLOUDFRONT", "WebAclArn": acl, "RulePriority": "0"},
                       status="ROLLBACK_COMPLETE", tags={"labrea:receiver": "eu-west-1/labrea-waf"})
        p = self.run_deploy("--region", "eu-west-1", "--cloudfront", "CloudFrontRulePriority=5")
        order = [a[:2] for a in self.calls if a[0] == "cloudformation" and a[1] in ("deploy", "delete-stack", "wait")]
        self.assertEqual(order, [["cloudformation", "delete-stack"], ["cloudformation", "wait"],
                                 ["cloudformation", "deploy"], ["cloudformation", "deploy"]])
        self.assertEqual(self.deploys()[0], ("us-east-1", "labrea-waf-cloudfront",
                                             {"Scope": "CLOUDFRONT", "RulePriority": "5", "WebAclArn": acl}))
        self.assertIn("ROLLBACK_COMPLETE", p.stdout)
        self.assertEqual(self.read_state()["stacks"]["us-east-1/labrea-waf-cloudfront"]["status"], "CREATE_COMPLETE")

    def test_failed_first_create_of_the_main_stack(self):
        racl = f"arn:aws:wafv2:eu-west-1:{ACCOUNT}:regional/webacl/site/3c4d"
        self.add_stack("eu-west-1/labrea-waf", {"WebAclArn": racl, "RulePriority": "0", "ExtraIPSetArns": ""},
                       status="ROLLBACK_COMPLETE")
        self.run_deploy("--region", "eu-west-1", "RulePriority=5")
        self.assertEqual(self.deploys(), [("eu-west-1", "labrea-waf",
                                           {"RulePriority": "5", "ExtraIPSetArns": "", "WebAclArn": racl})])
        self.assertEqual(len(self.ops("cloudformation", "delete-stack")), 1)

    def test_no_flag_leaves_a_failed_target_alone(self):
        for status in ("ROLLBACK_COMPLETE", "DELETE_FAILED"):
            self.setUp()
            self.add_stack("us-east-1/labrea-waf-cloudfront", {"Scope": "CLOUDFRONT"}, status=status,
                           tags={"labrea:receiver": "eu-west-1/labrea-waf"})
            p = self.run_deploy("--region", "eu-west-1", "RuleAction=BLOCK")
            self.assertEqual(self.deploys(), [("eu-west-1", "labrea-waf", {"RuleAction": "BLOCK"})], status)
            self.assertIn(f"is in {status}", p.stderr)
            self.assertIn("--no-cloudfront", p.stderr)

    def test_stacks_that_cannot_be_updated(self):
        for key, status, flags, text in (
            ("eu-west-1/labrea-waf", "UPDATE_ROLLBACK_FAILED", [], "Continue update rollback"),
            ("eu-west-1/labrea-waf", "UPDATE_IN_PROGRESS", [], "Wait until that operation ends"),
            ("us-east-1/labrea-waf-cloudfront", "DELETE_FAILED", ["--cloudfront"], "an earlier delete failed"),
        ):
            self.setUp()
            self.add_stack(key, {}, status=status, tags={"labrea:receiver": "eu-west-1/labrea-waf"})
            p = self.run_deploy("--region", "eu-west-1", *flags, ok=False)
            self.assertIn(f"is in {status}", p.stderr, key)
            self.assertIn(text, p.stderr, key)
            self.assertEqual(self.deploys(), [], key)

    def test_stack_of_the_earlier_version(self):
        self.add_stack("eu-west-1/labrea-waf", {"WafScope": "REGIONAL", "NamePrefix": "labrea"})
        p = self.run_deploy("--region", "eu-west-1", ok=False)
        self.assertIn("earlier version", p.stderr)
        self.assertEqual(self.deploys(), [])

    def test_refused_arguments(self):
        for args, text in (
            (["--region", "eu-west-1", "WafScope=CLOUDFRONT"], "WafScope is gone"),
            (["--region", "eu-west-1", "CloudFrontCreateWebAcl=true"], "need --cloudfront"),
            (["--region", "eu-west-1", "--cloudfront", "--no-cloudfront"], "not both"),
            (["--region", "eu-west-1", "--no-cloudfront", "CloudFrontRulePriority=2"], "do not go with --no-cloudfront"),
            (["--region", "eu-west-1", "AllowList=192.0.2.0/24,nope"], "AllowList="),
            (["--region"], "--region needs a region"),
            (["--bogus"], "unknown argument"),
            ([], "no region"),
        ):
            p = self.run_deploy(*args, ok=False)
            self.assertIn(text, p.stderr, args)
            self.assertEqual(self.deploys(), [], args)


if __name__ == "__main__":
    unittest.main()
