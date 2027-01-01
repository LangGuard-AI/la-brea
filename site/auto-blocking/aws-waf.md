---
title: Auto Blocking with AWS WAF
description: "Block the adversaries that came in through a lure in your own AWS WAF, about a minute after La Brea sees them. For regional resources and CloudFront."
permalink: /auto-blocking/aws-waf/
---
# AWS WAF

The AWS WAF package is one implementation of [auto blocking]({{ '/auto-blocking/' | relative_url }}). It keeps AWS WAF IP sets in your own AWS account up to date with addresses from La Brea's threat intelligence feed. A rule group that uses the IP sets goes into your web ACL, where it counts or blocks the requests from those addresses, about a minute after La Brea sees them. The package is in the source, in `integrations/aws-waf/`, under the Apache License 2.0.

By default, the package blocks only lured adversaries. [Auto Blocking]({{ '/auto-blocking/' | relative_url }}#why-only-lured-adversaries) tells why, and how the feed marks them.

## What the package adds

The package has two parts: one receiver, and one or more blocking targets.

- **The receiver** is in the region that you choose. It is a Lambda function with a function URL, which serves a write-only TAXII 2.1 collection. La Brea pushes its feed to it. A DynamoDB table holds the addresses and Secrets Manager holds the token. An EventBridge schedule starts a sweep every 15 minutes, and four CloudWatch alarms watch the receiver.
- **A blocking target** is two IP sets (IPv4 and IPv6) and a rule group, in one AWS WAF scope and one region. The rule group has one rule for each IP set. The receiver writes to every target. A target can also put its rule group into a web ACL: a web ACL that you have, or one that the target makes.

The main stack makes the receiver and, by default, a regional target in its own region. The regional target is for an Application Load Balancer, API Gateway and the other regional resources. CloudFront is optional. It needs a second, small stack in `us-east-1` with the CloudFront target ([CloudFront (optional)](#cloudfront-optional)).

## How it works

{% include waf-diagram.html %}

1. La Brea gives each address indicator that a lured adversary showed the property `x_labrea_lure` ([How the feed marks them]({{ '/auto-blocking/' | relative_url }}#how-the-feed-marks-them)).
2. Every minute, La Brea pushes new and changed objects to the receiver over TAXII 2.1, on HTTPS, with a token (`-feed-push-url`). When La Brea has sent nothing for 15 minutes, it reads the collection (a request without objects), so that the receiver knows that La Brea is still there. The function URL takes requests from the internet, but the receiver refuses each request that does not have the token, which it reads from Secrets Manager.
3. The receiver keeps only the indicators of one IPv4 or IPv6 address, never a network, and only the newest version of each. It stores the address in a DynamoDB table when the indicator is not revoked, has not expired, has a confidence of `MinConfidence` or more, and has the lure mark (when `BlockWhich` is `lured`). If not, it deletes that record.
4. After each push that has address indicators, and at each sweep, the receiver reads the whole table. It writes the IPv4 list (/32 entries) to the IPv4 set of each target, and the IPv6 list (/128 entries) to the IPv6 set of each target, but only when a set changes. If the receiver cannot write one set, it still writes the others. The `SetFailures` metric counts the sets that failed, and an alarm watches it. AWS WAF usually applies a change to an IP set within a minute.
5. In each target, the rule group has one rule for each set. In the web ACL, it counts or blocks the requests from those addresses (`RuleAction`). Addresses inside `AllowList` are never blocked.

An address leaves the sets in these cases:

- It expires. An address indicator is valid until 30 days after La Brea last saw the address. A sweep every 15 minutes takes out the addresses that have expired.
- You whitelist it on the status page, or add it to `-feed-ignore`. The feed then sends the indicator again as revoked, and the receiver takes the address out at the next push.

## Deploy

You need the AWS CLI version 2, and credentials that can create CloudFormation stacks with their IAM roles, Lambda functions, a DynamoDB table, a secret, an EventBridge schedule, CloudWatch alarms, AWS WAF IP sets, rule groups and web ACLs, and S3 buckets.

From a checkout of the source:

```
cd integrations/aws-waf
./deploy.sh --region <region>
```

The script makes a private S3 bucket for the package's files in each region that it deploys to, if the bucket does not exist (`<NamePrefix>-artifacts-<account>-<region>`). It packages the templates, deploys the stacks and prints their outputs. The main stack is `labrea-waf`, or the name that you give with `--stack`. It can be in any region.

The script's options:

| Option | What |
|---|---|
| `--region <region>` | The region of the main stack: the receiver and the regional target |
| `--stack <name>` | The name of the main stack. The default is `labrea-waf` |
| `--cloudfront` | Also deploy or update the CloudFront target, in the stack `<name>-cloudfront` in `us-east-1` |
| `--no-cloudfront` | Stop writing to the CloudFront target, then delete its stack |

With neither `--cloudfront` nor `--no-cloudfront`, the script also updates the CloudFront target stack, if it exists.

Give parameters after the options, as `NAME=VALUE`:

| Parameter | Default | What |
|---|---|---|
| `NamePrefix` | `labrea` | The start of each resource name, in both stacks |
| `RuleAction` | `COUNT` | `COUNT` or `BLOCK`, in both stacks |
| `BlockWhich` | `lured` | `lured` or `all` |
| `MinConfidence` | `60` | The lowest confidence that is blocked, 0 to 100 |
| `AllowList` | empty | CIDRs that are never blocked, with commas between them |
| `MaxAddresses` | `10000` | The most addresses in each IP set, 1 to 10,000 |
| `AlarmTopicArn` | empty | An SNS topic for the alarms |
| `NoRequestMinutes` | `60` | The minutes without a request from La Brea before an alarm, 35 to 1440 |
| `Regional` | `true` | `true` makes the regional target in the main stack's region. `false` makes none |
| `WebAclArn` | empty | The ARN of a regional web ACL that you have, in the main stack's region. The stack adds its rule group to it |
| `CreateWebAcl` | `false` | `true` makes a regional web ACL with the rule group in it |
| `RulePriority` | `0` | The priority of the rule that the stack adds to `WebAclArn` |
| `ExtraIPSetArns` | empty | The ARNs of the IP sets of other targets, with commas between them. With `--cloudfront`, the script adds the CloudFront target's two sets |

These parameters go to the CloudFront target stack:

| Parameter | Default | What |
|---|---|---|
| `CloudFrontWebAclArn` | empty | The ARN of a CloudFront web ACL that you have. The stack adds its rule group to it |
| `CloudFrontCreateWebAcl` | `false` | `true` makes a CloudFront web ACL with the rule group in it |
| `CloudFrontRulePriority` | `0` | The priority of the rule that the stack adds to `CloudFrontWebAclArn` |

`BlockWhich=lured` blocks only addresses with the lure mark, and `all` blocks every address in the feed. An indicator without a confidence is blocked only when `MinConfidence` is 0. Without `AlarmTopicArn`, the alarms notify nobody. Give `WebAclArn` or `CreateWebAcl=true`, not both: the template refuses the two together. With neither, the stack changes no web ACL. The same is true for `CloudFrontWebAclArn` and `CloudFrontCreateWebAcl`. `Regional=false` needs at least one ARN in `ExtraIPSetArns`, for example from `--cloudfront`. If you gave `WebAclArn` or `CreateWebAcl=true` before, also give `WebAclArn=` and `CreateWebAcl=false`: the template refuses them with `Regional=false`. Before you do this, remove your resources from a web ACL that the regional target made.

If the first deploy of a stack fails, CloudFormation removes what it made and keeps the empty stack (`ROLLBACK_COMPLETE`). CloudFormation cannot update such a stack. The next run of the script deletes it and makes it again, with the values that you gave before and the values that you give now.

Examples:

- Add the rule group to a regional web ACL that you have: `./deploy.sh --region <region> WebAclArn=<web ACL ARN> RulePriority=<priority>`
- Make a new regional web ACL: `./deploy.sh --region <region> CreateWebAcl=true`
- Also add a rule group to a CloudFront web ACL that you have: `./deploy.sh --region <region> --cloudfront CloudFrontWebAclArn=<web ACL ARN>`
- CloudFront only, with a new CloudFront web ACL: `./deploy.sh --region <region> --cloudfront Regional=false CloudFrontCreateWebAcl=true`

Do not change `NamePrefix` on a stack that is in use. A new value makes new IP sets and a new rule group, and with `CreateWebAcl=true` a new web ACL that protects no resource. A web ACL that you edited yourself, or a web ACL that the stack made and that is still associated, keeps the old rule group. The receiver no longer updates the IP sets of that rule group, so it goes on counting or blocking an old list. To change `NamePrefix`, move to a second stack:

1. Deploy a second stack with another `--stack` name and the new `NamePrefix`.
2. Connect its rule group to your web ACL, with another `RulePriority`.
3. Connect La Brea to the second stack ([Connect La Brea](#connect-la-brea)): set `LABREA_FEED_PUSH_TOKEN` to the token from its `TokenCommand` output, and `-feed-push-url` to its `CollectionUrl` output. The second stack has its own function URL: open the path to it ([Open the path to the receiver](#open-the-path-to-the-receiver)). Then restart La Brea.
4. Make sure that the IP sets of the second stack fill. After a change of `-feed-push-url`, La Brea sends the whole feed.
5. Remove the old stack ([Remove](#remove)). Do not do step 6 there: La Brea now pushes to the second stack.

**Upgrade from the earlier version.** A stack from the earlier version of this package has the parameter `WafScope`. CloudFormation cannot update it to this version, because the IP sets and the rule group are now in a nested stack with the same names. The script stops on such a stack. Move to a second stack with the steps above, with another `--stack` name and another `NamePrefix`.

The outputs of the main stack:

| Output | What |
|---|---|
| `CollectionUrl` | The value for La Brea's `-feed-push-url` |
| `TokenSecretArn` | The secret that holds the token |
| `TokenCommand` | An AWS CLI command that prints the token |
| `RuleGroupArn` | The rule group of the regional target |
| `IPv4SetArn`, `IPv6SetArn` | The two IP sets of the regional target |
| `WebAclArn` | The web ACL that the stack made, or added its rule to |
| `IPSetArns` | All the IP sets that the receiver writes |

`RuleGroupArn`, `IPv4SetArn` and `IPv6SetArn` are there only with `Regional=true`. `WebAclArn` is there only with `WebAclArn` or `CreateWebAcl=true`. The CloudFront target stack has the outputs `RuleGroupArn`, `IPv4SetArn`, `IPv6SetArn` and, with `CloudFrontWebAclArn` or `CloudFrontCreateWebAcl=true`, `WebAclArn`.

## Connect it to your web ACL

A target's rule group counts or blocks nothing until it is in a web ACL. For each target, choose one of these cases. The text uses the regional parameters. For CloudFront, use `CloudFrontWebAclArn`, `CloudFrontCreateWebAcl` and `CloudFrontRulePriority`.

### You have a web ACL

Give its ARN in `WebAclArn`. The stack adds one rule to the web ACL: `<NamePrefix>-feed`, which uses the target's rule group with no override, at `RulePriority`. It keeps all the other rules and settings of the web ACL. When you change `RulePriority`, the stack changes the rule's priority. When you change `WebAclArn`, the stack moves the rule to the new web ACL. When you delete the stack, the stack removes the rule.

To find the ARN, run `aws wafv2 list-web-acls --scope REGIONAL --region <region> --query 'WebACLs[].[Name,ARN]'`. For CloudFront, use `--scope CLOUDFRONT --region us-east-1`. The web ACL must be in the same scope and region as the target: for `WebAclArn`, a regional web ACL in the main stack's region. The rule group uses 2 web ACL capacity units (WCUs). If the web ACL does not have them, the stack fails and tells why.

Choose a `RulePriority`:

- AWS WAF runs the rules from the lowest priority number up. Give a number that comes before your rules that allow traffic. Otherwise, an allow rule can let a listed address through before the rule group sees it.
- Give a number that no other rule uses. If another rule uses it, the stack fails. The reason names the priorities that are in use and a free one. Run the script again with a free `RulePriority`.
- To see the priorities, run `aws wafv2 get-web-acl --name <name> --id <id> --scope REGIONAL --region <region> --query 'WebACL.Rules[].[Priority,Name]'`.

**When a tool manages the web ACL.** If CloudFormation or Terraform manages the web ACL, do not use `WebAclArn`. That tool's next change to the web ACL removes a rule that the tool does not know. Add the rule group in that tool's code instead. Use the `RuleGroupArn` output.

In CloudFormation, add this to the `Rules` of the `AWS::WAFv2::WebACL`:

```yaml
- Name: labrea-feed
  Priority: 0
  Statement:
    RuleGroupReferenceStatement:
      Arn: <RuleGroupArn>
  OverrideAction:
    None: {}
  VisibilityConfig:
    SampledRequestsEnabled: true
    CloudWatchMetricsEnabled: true
    MetricName: labrea-feed
```

In Terraform, add this block to the `aws_wafv2_web_acl` resource:

```hcl
rule {
  name     = "labrea-feed"
  priority = 0

  override_action {
    none {}
  }

  statement {
    rule_group_reference_statement {
      arn = "<RuleGroupArn>"
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "labrea-feed"
    sampled_requests_enabled   = true
  }
}
```

The stack refuses a web ACL that AWS Firewall Manager manages, and fails. Firewall Manager lets each account add its own rules and rule groups to the web ACLs that it manages, between the rule groups of Firewall Manager. Add the rule group by hand, as below.

**Add it by hand.** To add the rule group yourself, deploy with neither `WebAclArn` nor `CreateWebAcl`, then:

1. Open [Web ACLs](https://console.aws.amazon.com/wafv2/homev2/web-acls) in the AWS WAF console, in the main stack's region. For CloudFront, choose Global (CloudFront). Open the web ACL that protects your resources.
2. Add a rule that uses a rule group, and choose the rule group of the `RuleGroupArn` output from your own rule groups. Give the rule a name, for example `labrea-feed`.
3. Do not override the rule group's action. The `RuleAction` parameter sets it.
4. Give the rule a priority that comes before every rule that allows traffic, and save.

With the AWS CLI, `aws wafv2 get-web-acl` gives the web ACL and its lock token. Add this rule to its rules, with a priority that no other rule uses, and send the web ACL back with `aws wafv2 update-web-acl`. That command replaces the whole web ACL: send back every rule and every setting that is there (the default action, the visibility settings, the custom response bodies, the CAPTCHA and challenge settings, the token domains and the others), or you lose them.

```
{
  "Name": "labrea-feed",
  "Priority": 0,
  "Statement": {"RuleGroupReferenceStatement": {"ARN": "<RuleGroupArn>"}},
  "OverrideAction": {"None": {}},
  "VisibilityConfig": {
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "labrea-feed"
  }
}
```

### You have no web ACL

Deploy with `CreateWebAcl=true`. The stack makes the web ACL `<NamePrefix>-web-acl`, with the default action Allow and one rule: the rule group, at priority 0, with no override. Its ARN is the `WebAclArn` output. The stack associates no resource with it. Do that yourself:

- **Regional resources.** In the AWS WAF console, open the web ACL and add your resources to its associated AWS resources. With the AWS CLI, run `aws wafv2 associate-web-acl --web-acl-arn <WebAclArn> --resource-arn <resource ARN> --region <region>` for each resource.
- **CloudFront.** Deploy with `--cloudfront CloudFrontCreateWebAcl=true`. Then, in the CloudFront console, open each distribution and set its AWS WAF web ACL to the `WebAclArn` output of the CloudFront target stack. With the AWS CLI, run `aws cloudfront get-distribution-config --id <distribution ID>`. It gives an `ETag` and a `DistributionConfig`. Save only the `DistributionConfig` object to a file, for example `config.json`, and set its `WebACLId` to the web ACL's ARN. Then run `aws cloudfront update-distribution --id <distribution ID> --if-match <ETag> --distribution-config file://config.json`.

A resource has at most one web ACL. If your resource has one already, use [You have a web ACL](#you-have-a-web-acl). The web ACL that the stack makes is deleted with the stack ([Remove](#remove)).

### Rule group only

Give neither `WebAclArn` nor `CreateWebAcl`. The stack changes no web ACL. Add the `RuleGroupArn` output to your web ACL yourself: by hand, or in the code of the tool that manages the web ACL ([You have a web ACL](#you-have-a-web-acl)).

## CloudFront (optional)

AWS WAF keeps every resource for CloudFront (web ACLs, IP sets and rule groups) in `us-east-1`, US East (N. Virginia). CloudFormation makes a stack's resources only in the stack's own region. So the CloudFront target must be a stack in `us-east-1`. Only this small stack goes there: two IP sets, a rule group and, if you ask for it, a web ACL or the function that adds the rule. The script also makes a bucket for the package's files there. The receiver, its table and its secret stay in the region that you chose. The main stack can be in any region, `us-east-1` too.

To add the CloudFront target, run the script with `--cloudfront`:

```
./deploy.sh --region <region> --cloudfront CloudFrontWebAclArn=<web ACL ARN>
```

The script first deploys or updates the stack `<name>-cloudfront` in `us-east-1`, from `target.yaml` with the parameter `Scope=CLOUDFRONT`. Then it deploys the main stack, with the CloudFront target's two IP sets in `ExtraIPSetArns`. La Brea needs no change: the receiver writes to both targets. Later runs of the script, with no flag, update both stacks. If you do not need the regional target, add `Regional=false` ([Deploy](#deploy) tells which other values to clear).

A CloudFront target belongs to the main stack that made it. The script puts the region and the name of that main stack in the tag `labrea:receiver` of the target stack. It stops when another main stack, for example one with the same name in another region, would change or delete that target. Two receivers that write the same IP sets would write their lists over each other.

To remove the CloudFront target, run `./deploy.sh --region <region> --no-cloudfront`. The script first deploys the main stack without the CloudFront target's IP sets, so the receiver stops writing them. Then it deletes the CloudFront target stack and waits. If the stack made the CloudFront web ACL and a distribution still uses it, the delete fails. Remove the web ACL from the distribution, then run the command again.

## Connect La Brea

On a host set up with `install.sh`:

1. On your machine, run the `TokenCommand` output. It prints the token.
2. On the La Brea host, run `sudoedit /etc/labrea/secrets.env` and add the line `LABREA_FEED_PUSH_TOKEN=<the token>`.
3. Run `sudoedit /etc/labrea/labrea.conf` and add `-feed-push-url=<CollectionUrl>` to `LABREA_FLAGS`.
4. Open the path to the receiver ([Open the path to the receiver](#open-the-path-to-the-receiver)).
5. Run `sudo systemctl restart labrea`. The status page shows how the push is doing.

In Docker, set `LABREA_FEED_PUSH_TOKEN` in the shell or in `.env`, add `- -feed-push-url=<CollectionUrl>` to the `command` list in `compose.yaml`, and run `docker compose up -d`.

The push URL changes only on the command line, never in the status page's Settings view. The first push sends the whole feed. After that, La Brea sends only what changed, also after a restart.

## Open the path to the receiver

La Brea must reach the function URL over HTTPS. The function URL is a host name on the internet, and AWS can change its addresses. A host set up with `install.sh` makes no DNS queries, and its firewall drops new outbound traffic, so the push fails until you open a path. Choose one of these:

- **Pin the addresses.** On your machine, look up the function URL's host name (`dig +short <host>`). On the La Brea host, add a line to `/etc/hosts` for each address. After a reboot, make sure that the lines are still there: cloud-init can write `/etc/hosts`. In the firewall file, in the output chain under `# rules you add`, add a rule with those addresses. The firewall file is `/etc/nftables.conf` on Ubuntu and `/etc/sysconfig/nftables.conf` on Amazon Linux (`install.sh` uses the file that the nftables service loads):

  ```
  ip daddr { 203.0.113.20, 203.0.113.21 } tcp dport 443 meta skuid "labrea" accept
  ```

  Load it with `sudo nft -c -f <firewall file> && sudo systemctl reload nftables`. Then add an outbound rule for TCP 443 to each address in the security group of the interface that has the default route (on a host from `deploy/ec2.sh`, `<NAME>-tarpit`). When AWS changes the addresses, the push fails and the status page shows it. Do these steps again with the new addresses. La Brea keeps what it could not send, and sends it when the path is open again.
- **Let the host look up the name.** In the firewall file, allow the host's DNS queries to the VPC's DNS server, and TCP 443 to any address for the `labrea` user. Add an outbound rule for TCP 443 in the security group. This keeps working when the addresses change. La Brea itself connects only to the hosts of its outbound URLs, but the firewall no longer holds it to them.

In Docker, `deploy/docker-egress.sh` drops new outbound connections from the container. Add an accept line for each address above the drop, as the script's comments show.

## Count first, then block

The stacks start with `RuleAction=COUNT`: the web ACLs count the requests from the addresses and let them through. For some days, look at the rule group's metrics in CloudWatch and at the web ACL's sampled requests. The metrics of the CloudFront target are in `us-east-1`. If no real user shows up there, change to block:

```
./deploy.sh --region <region> RuleAction=BLOCK
```

Give the same `--region`, and the same `--stack` if you gave one, as at the first deploy. With another name, or with another region, the script makes a second main stack, and the first one goes on counting. With the same name in another region, the script stops when the first main stack has a CloudFront target ([CloudFront (optional)](#cloudfront-optional)). When the CloudFront target stack exists, the script changes it too, so both targets block. At the end of each deploy, the script prints this command with the region, the stack and the options that it used. The other parameters keep their values. To go back, deploy again with `RuleAction=COUNT`.

A change that blocks fewer addresses (`BlockWhich=lured`, a higher `MinConfidence`, a new `AllowList` network) applies at the next sweep, within 15 minutes. A change that blocks more (`BlockWhich=all`, a lower `MinConfidence`) adds an address only when La Brea sends a new version of its indicator, because La Brea sends only new and changed objects. A network taken out of `AllowList` applies at the next sweep.

## Limits and notes

- An IP set holds at most 10,000 addresses (`MaxAddresses`, for each set). Past that, the receiver keeps the addresses with the highest confidence, then the latest expiry, and counts the rest in the `DroppedByCap` metric. One alarm watches that metric, one watches the `SetFailures` metric, one watches the receiver's errors, and one fires when the receiver gets no request from La Brea for `NoRequestMinutes`. Set `AlarmTopicArn` to get their notifications.
- The receiver counts each request with the token in the `AuthenticatedRequests` metric: the pushes, and the read of the collection that La Brea makes when it has sent nothing for 15 minutes. When the metric has no data for `NoRequestMinutes` (default 60), the alarm fires: La Brea stopped, cannot reach the function URL, or sends a wrong token. The alarm is in the ALARM state from the deploy until La Brea connects. With a La Brea release that does not make this read, the alarm also fires when the feed is quiet for that long.
- La Brea pushes to one collection URL. One receiver writes to every target, so one push serves your regional resources and CloudFront.
- If the receiver cannot write one IP set, it still writes the others. The `SetFailures` metric counts the IP sets that failed, and an alarm watches it. A push from La Brea fails only when the receiver can write no IP set. Each push and each sweep tries the failed IP sets again.
- The script makes the regional target in the main stack's region, and the CloudFront target. For a regional target in another region, deploy `target.yaml` in that region yourself. Package it with an S3 bucket in that region, then deploy it with the parameter `Scope=REGIONAL` (the default; the other value is `CLOUDFRONT`):

  ```
  cd integrations/aws-waf
  aws cloudformation package --region <region> --template-file target.yaml --s3-bucket <bucket> --output-template-file target-packaged.yaml
  aws cloudformation deploy --region <region> --stack-name labrea-waf-target --template-file target-packaged.yaml --capabilities CAPABILITY_IAM CAPABILITY_AUTO_EXPAND --parameter-overrides Scope=REGIONAL
  ```

  Add `WebAclArn=<web ACL ARN>` or `CreateWebAcl=true` to the parameters to connect it to a web ACL. Then give its `IPv4SetArn` and `IPv6SetArn` outputs to the main stack: `./deploy.sh --region <region of the main stack> ExtraIPSetArns=<IPv4SetArn>,<IPv6SetArn>`.
- The lure mark needs a La Brea release that sends `x_labrea_lure`. An older release sends no mark, so with `BlockWhich=lured` nothing is blocked. After the upgrade, a lure login from before the upgrade does not give the `credential` mark.
- The feed also gives `x_labrea_zero_day` to the address indicators of a [0-Day adversary]({{ '/docs/status-page/' | relative_url }}#0-day-adversaries). The receiver does not use it: `BlockWhich` is `lured` or `all`.
- An address can be shared: cloud egress, carrier-grade NAT, VPN and Tor exits. A lured adversary can have the same address as some of your real users. Count first, and put your own networks and those of your partners in `AllowList`.
- The feed reports only hostile adversaries, and the receiver uses only their single addresses. It ignores networks and all other indicators.

## Remove

1. If you added the rule group to a web ACL yourself (by hand, or in the code of a tool), take that rule out. AWS WAF does not delete a rule group that a web ACL uses, so the stack delete fails until you do. The rule that the stack added (`WebAclArn`, `CloudFrontWebAclArn`) needs no step: the stack removes it.
2. If the stack made a web ACL (`CreateWebAcl`, `CloudFrontCreateWebAcl`), remove it from every resource first. For a regional resource, use the AWS WAF console, or run `aws wafv2 disassociate-web-acl --resource-arn <resource ARN> --region <region>`. For CloudFront, set the distribution's web ACL to none. AWS WAF does not delete a web ACL that a resource uses.
3. Delete the main stack: `aws cloudformation delete-stack --stack-name labrea-waf --region <region>`, or in the [CloudFormation console](https://console.aws.amazon.com/cloudformation/home#/stacks). The regional target goes with it.
4. If you have the CloudFront target, delete its stack after the main stack: `aws cloudformation delete-stack --stack-name labrea-waf-cloudfront --region us-east-1` (the main stack's name, then `-cloudfront`). To remove only the CloudFront target, use `--no-cloudfront` ([CloudFront (optional)](#cloudfront-optional)).
5. If you added the IP sets of another target to `ExtraIPSetArns`, take them out of `ExtraIPSetArns` before you delete that target's stack. If not, the receiver cannot write those sets, and the `SetFailures` alarm fires.
6. On La Brea, remove `-feed-push-url` and `LABREA_FEED_PUSH_TOKEN`, close the path you opened, and restart it.
7. The S3 buckets for the package's files stay: one in each region where the script deployed. Empty them and delete them if you will not deploy again.

## Cost

The receiver's cost depends on how many addresses it keeps. It is lowest with `BlockWhich=lured`, where the table holds only the lured adversaries. AWS charges for these parts:

- Lambda: one call for each push (at most one a minute), for each read of the collection when La Brea has nothing to push (every 15 minutes), and for each sweep (every 15 minutes). The function that adds the rule to a web ACL runs only when CloudFormation creates, changes or deletes the stack.
- DynamoDB on-demand: a write for each address indicator in a push, and a read of the whole table after each push that has address indicators and at each sweep. This part grows with the table. With `BlockWhich=all` and full IP sets, each read of the table is thousands of records.
- Secrets Manager: one secret, charged each month, and its reads.
- CloudWatch: four alarms, five custom metrics (`DroppedByCap`, `Blocked4`, `Blocked6`, `SetFailures` and `AuthenticatedRequests`), and the logs of the receiver and of the function that adds the rule.
- AWS WAF: each web ACL, the rules and rule groups in it, and the requests that it inspects. The CloudFront target adds a rule group to a second web ACL. A web ACL that the stack makes is charged like any other web ACL.

See the pricing of [Lambda](https://aws.amazon.com/lambda/pricing/), [DynamoDB](https://aws.amazon.com/dynamodb/pricing/on-demand/), [Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/), [CloudWatch](https://aws.amazon.com/cloudwatch/pricing/) and [AWS WAF](https://aws.amazon.com/waf/pricing/). Prices change, so check the AWS pricing pages before you budget.
