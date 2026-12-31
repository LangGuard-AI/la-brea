# La Brea feed to AWS WAF

This package puts the addresses in La Brea's threat feed into AWS WAF IP sets, about a minute
after La Brea sees them. By default it lists only adversaries that came in through a lure
(a lure kit credential or the 404 seep). Other scanners are not listed. It is one implementation
of La Brea's auto blocking. Full guide, with a diagram: <https://labrea.langguard.ai/auto-blocking/aws-waf/>.

La Brea pushes its STIX 2.1 feed over TAXII 2.1 every minute (`-feed-push-url`). The package has
one receiver and one or more blocking targets:

- The main stack (`template.yaml`), in any region: a Lambda function URL that serves a write-only
  TAXII 2.1 collection and checks a token, a DynamoDB table of the address indicators (newest
  version of each), a sweep every 15 minutes that removes expired addresses, and four CloudWatch
  alarms. By default it also holds a regional blocking target in its own region, as a nested
  stack.
- A blocking target (`target.yaml`): two WAF IP sets (IPv4 and IPv6) in one WAF scope and region,
  and a rule group with one rule for each IP set. It counts (default) or blocks. The target can
  add the rule group to a web ACL that exists (`WebAclArn`), make a new web ACL
  (`CreateWebAcl=true`), or change no web ACL.
- CloudFront is optional: `deploy.sh --cloudfront` adds a second target stack in us-east-1,
  because AWS WAF keeps every CloudFront resource in us-east-1. The receiver stays in your region
  and writes the IP sets of both targets.

## Deploy

You need the AWS CLI v2 and credentials that can create these resources.

```sh
./deploy.sh --region eu-west-1                                  # regional target only
./deploy.sh --region eu-west-1 WebAclArn=<your regional web ACL>  # add the rule group to it
./deploy.sh --region eu-west-1 CreateWebAcl=true                # make a new web ACL
./deploy.sh --region eu-west-1 --cloudfront                     # also a CloudFront target
./deploy.sh --region eu-west-1 --cloudfront CloudFrontWebAclArn=<your CloudFront web ACL>
```

`deploy.sh` makes a private bucket `<NamePrefix>-artifacts-<account>-<region>` for the code (and
one in us-east-1 for the CloudFront target), deploys the stacks, and prints their outputs. The
main stack is named `labrea-waf` (change it with `--stack`); the CloudFront target is
`<stack>-cloudfront` in us-east-1. The script deploys the CloudFront target first, then the main
stack with the CloudFront IP sets in `ExtraIPSetArns`.

Parameters go as `Name=Value`:

| Parameter | Stack | Meaning |
|---|---|---|
| `NamePrefix` | both | Prefix of the resource names (default `labrea`) |
| `RuleAction` | both | `COUNT` (default) or `BLOCK` |
| `BlockWhich` | main | `lured` (default) or `all` |
| `MinConfidence` | main | Lowest indicator confidence that is listed (default 60) |
| `AllowList` | main | CIDRs that are never listed |
| `MaxAddresses` | main | Most addresses per IP set (default 10000, the WAF limit) |
| `AlarmTopicArn` | main | An SNS topic for the alarms |
| `NoRequestMinutes` | main | Minutes without a request from La Brea before the `NoRequests` alarm (default 60, 20 to 1440) |
| `Regional` | main | `true` (default): a regional target in the main stack's region |
| `WebAclArn` | main | A regional web ACL that exists: the stack adds one rule to it |
| `CreateWebAcl` | main | `true`: a new regional web ACL with only the rule group |
| `RulePriority` | main | The priority of the rule in the web ACL of `WebAclArn` (default 0) |
| `ExtraIPSetArns` | main | IP sets of other target stacks that the receiver writes too |
| `CloudFrontWebAclArn` | CloudFront | `WebAclArn` of the CloudFront target |
| `CloudFrontCreateWebAcl` | CloudFront | `CreateWebAcl` of the CloudFront target |
| `CloudFrontRulePriority` | CloudFront | `RulePriority` of the CloudFront target |

Run the script again to change a value, with the same `--region` (and `--stack`, if you gave one):
with another region or name it makes a second stack. A value you do not give stays as it is, and
a new CloudFront target gets the `NamePrefix` of the main stack. An existing CloudFront target is
updated too (so `RuleAction=BLOCK` reaches both). `--no-cloudfront` updates the main stack first
(the receiver stops writing the CloudFront IP sets), then deletes the CloudFront target. If the
CloudFront target stack is gone already, `--no-cloudfront` removes the ARNs of its IP sets
(`<NamePrefix>-ipv4` and `<NamePrefix>-ipv6` in us-east-1) from `ExtraIPSetArns`, and
`--cloudfront` replaces them with the ARNs of the new IP sets. The script prints the command to run
again at the end of each deploy.

The CloudFront target belongs to the main stack that made it: the stack tag `labrea:receiver`
holds `<region>/<stack>` of that main stack. The script stops when another main stack (for
example the same `--stack` in another region) would change or delete it. A stack whose first
create failed (`ROLLBACK_COMPLETE`) is deleted and made again, with the values given before and
now; the script stops on other states that CloudFormation cannot update.

Without the script:

```sh
aws cloudformation package --template-file template.yaml --s3-bucket <bucket> --output-template-file packaged.yaml
aws cloudformation deploy --template-file packaged.yaml --stack-name labrea-waf \
  --capabilities CAPABILITY_IAM CAPABILITY_AUTO_EXPAND
```

`package` uploads the code and the nested `target.yaml`. For a CloudFront target, package and
deploy `target.yaml` in us-east-1 with `Scope=CLOUDFRONT` (bucket in us-east-1), then give its
`IPv4SetArn` and `IPv6SetArn` outputs to the main stack as `ExtraIPSetArns`. For a regional
target in another region, do the same in that region with `Scope=REGIONAL`.

## Connect La Brea

1. Read the token: run the `TokenCommand` output.
2. On the La Brea host, add `LABREA_FEED_PUSH_TOKEN=<token>` to `/etc/labrea/secrets.env`
   (root only), add `-feed-push-url=<CollectionUrl output>` to `LABREA_FLAGS` in
   `/etc/labrea/labrea.conf`, then run `sudo systemctl restart labrea`.
3. La Brea must reach the function URL over HTTPS (TCP 443). If its egress is locked, allow it.
4. The status page shows the push's health. The function's log shows each POST and the
   addresses it adds and removes.

## Connect the rule group to a web ACL

- `WebAclArn`: a custom resource (`src/webacl_rule.py`) adds one rule, `<NamePrefix>-feed`, to
  that web ACL at `RulePriority`, and removes it when the stack is deleted or `WebAclArn`
  changes. It copies every other setting of the web ACL, because UpdateWebACL replaces the whole
  web ACL. It refuses a web ACL that AWS Firewall Manager manages, a priority that another rule
  uses, a rule with the same name that references another rule group, and a web ACL in another
  scope, region or account. If CloudFormation or Terraform manages that web ACL, add the rule
  group in that tool's code instead: the next apply of that tool removes a rule it does not
  know. For a web ACL that Firewall Manager manages, add the rule group by hand, between the
  rule groups of Firewall Manager (Firewall Manager lets each account do that).
- `CreateWebAcl=true`: a new web ACL `<NamePrefix>-web-acl` with only the rule group and the
  default action Allow. It is associated with no resource: associate your resources with it.
- Neither: add the `RuleGroupArn` output to your web ACL (same scope and region) as a rule group
  rule, with no override.

It counts first. When the counts look right, run
`./deploy.sh --region <region> RuleAction=BLOCK` (add `--stack <name>` if you gave one).

## Notes

- Only indicators with one address (`[ipv4-addr:value = '...']`, `[ipv6-addr:value = '...']`)
  are used. Networks and other patterns are ignored.
- In lured mode an address is listed only when its indicator has `x_labrea_lure`. A La Brea
  build without that property lists nothing in this mode. Logins that La Brea plants inside its
  own fake hosts do not count as lures: only a lure kit's credential, a 404 seep bait file's
  login, and a 404 seep probe do.
- An address leaves the IP sets when La Brea revokes it (for example, the operator whitelists
  it on the status page), when its `valid_until` passes (30 days after La Brea last saw it), or
  when it falls in `AllowList`.
- After `BlockWhich` changes from `lured` to `all`, addresses without a lure come in as La Brea
  sends new versions of them; La Brea sends only new and changed objects.
- The IP sets fill at the first POST with address indicators, or at the next sweep (at most 15
  minutes).
- One push serves every target. The receiver writes each IP set only when its content changes.
  When one IP set fails, the receiver still writes the others and counts the failure in the
  `SetFailures` metric, which has its own alarm. A push gets an error only when no IP set could
  be written; a sweep gets one when any IP set failed. The next push or sweep tries again.
- La Brea pushes only new and changed objects. When it has sent nothing for 15 minutes, it reads
  the collection (a GET, no objects). The receiver counts each request with the token in the
  `AuthenticatedRequests` metric. The `NoRequests` alarm fires when that metric has no data for
  `NoRequestMinutes`: La Brea stopped, cannot reach the function URL, or sends a wrong token. The
  alarm is in the ALARM state from the deploy until La Brea connects. With a La Brea release that
  does not make this read, the alarm also fires when the feed is quiet for that long.
- Do not change `NamePrefix` on a stack in use. A new value makes a new rule group and new IP
  sets; a web ACL that you edited yourself keeps the old rule group, whose IP sets then stay as
  they are. To change it, deploy a second stack (`--stack`), swap the rule group in the web ACL,
  point La Brea at the second stack (its `CollectionUrl` and token; open the path to its
  function URL; restart), check that its IP sets fill, then delete the old stack.
- A stack from the earlier version of this package (with the `WafScope` parameter) cannot be
  updated in place: the IP sets and the rule group moved to a nested stack with the same names.
  `deploy.sh` stops with the steps: deploy a second stack, swap the rule group, point La Brea at
  the second stack, delete the old stack.
- Shared addresses (cloud egress, carrier NAT) can be listed. Use `AllowList` for your own.
- To remove: take the rule group out of every web ACL that you edited yourself, disassociate
  your resources from a web ACL that the stack made, then delete the stacks (`--no-cloudfront`
  first for the CloudFront target) and the buckets. The rule that `WebAclArn` added goes with
  the stack.

## Files

- `template.yaml`: the main stack (receiver; nests `target.yaml` for the regional target).
- `target.yaml`: one blocking target (IP sets, rule group, optional web ACL or web ACL rule).
- `src/app.py`: the receiver. `src/webacl_rule.py`: the custom resource of `WebAclArn`.
- `deploy.sh`: packages and deploys the stacks.
- `local/shim.py`: the receiver on a local port, with the fakes of `local/fakes.py`.
- `tests/`: unit tests (standard library only). `contract/`: La Brea's real push against the shim.

## Test

```sh
python3 -m unittest discover -s tests -v   # standard library only; tests/test_deploy.py runs deploy.sh with a stub aws
python3 local/shim.py --port 8443 --token test --state /tmp/sets.json   # local receiver, fake AWS (--cloudfront: two targets)
sam validate --lint -t template.yaml && sam validate --lint -t target.yaml   # local cfn-lint
go test ./integrations/aws-waf/contract/  # from the repository root: La Brea's push against the shim
```

License: Apache-2.0 (see LICENSE).
