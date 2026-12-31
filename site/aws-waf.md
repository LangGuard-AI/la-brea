---
title: AWS WAF
description: "Block the adversaries that came in through a lure in your own AWS WAF, about a minute after La Brea sees them."
permalink: /aws-waf/
---
# AWS WAF

The AWS WAF package keeps two AWS WAF IP sets in your own AWS account up to date with addresses from La Brea's threat intelligence feed. A rule group that uses the two sets goes into your web ACL, where it counts or blocks the requests from those addresses, about a minute after La Brea sees them. The package is in the source, in `integrations/aws-waf/`, under the Apache License 2.0.

## What it does

By default, the package blocks only lured adversaries: those that used a leaked lure login or probed your own web app through the 404 seep ([Lures]({{ '/lures/' | relative_url }})). Most adversaries at La Brea scan the whole internet and find La Brea by chance. Many of them are research scanners, short-lived cloud hosts, or addresses that many people share. A lured adversary found your own web site or web app: it used a login that it took from your site, or it probed your app. That shows interest in you, not only in any address. Lured adversaries are also few, so the risk of blocking a real user stays low. To block every address that the feed reports, deploy with `BlockWhich=all`.

## How it works

{% include waf-diagram.html %}

1. La Brea gives each address indicator that a lured adversary showed the property `x_labrea_lure`: `credential` when the adversary logged in with a lure login (from a lure kit, or from a 404 seep bait file), `seep` when it probed a 404 seep site, or both. La Brea also plants logins inside its own fake hosts, for example a password in a backup script on a fake file server. An adversary that uses one of those found it by scanning La Brea, not through a lure, so its addresses get no mark. This is also true when it is the same account as in a bait file, but the adversary found it inside La Brea. The seep site's name never goes into the feed. Your own traffic (`-operator-nets`) never goes into the feed.
2. Every minute, La Brea pushes new and changed objects to the receiver over TAXII 2.1, on HTTPS, with a token (`-feed-push-url`). The receiver is a Lambda function with a function URL in your account. The URL takes requests from the internet, but the receiver refuses each request that does not have the token, which it reads from Secrets Manager.
3. The receiver keeps only the indicators of one IPv4 or IPv6 address, never a network, and only the newest version of each. It stores the address in a DynamoDB table when the indicator is not revoked, has not expired, has a confidence of `MinConfidence` or more, and has the lure mark (when `BlockWhich` is `lured`). If not, it deletes that record.
4. After each push that has address indicators, and at each sweep, the receiver reads the whole table and writes the IPv4 set (/32 entries) and the IPv6 set (/128 entries), but only when a set changes. AWS WAF usually applies a change to an IP set within a minute.
5. The rule group has one rule for each set. In your web ACL, it counts or blocks the requests from those addresses (`RuleAction`). Addresses inside `AllowList` are never blocked.

An address leaves the sets in these cases:

- It expires. An address indicator is valid until 30 days after La Brea last saw the address. A sweep every 15 minutes takes out the addresses that have expired.
- You whitelist it on the status page, or add it to `-feed-ignore`. The feed then sends the indicator again as revoked, and the receiver takes the address out at the next push.

## Deploy

You need the AWS CLI version 2, and credentials that can create a CloudFormation stack with its IAM roles, a Lambda function, a DynamoDB table, a secret, an EventBridge schedule, CloudWatch alarms, AWS WAF IP sets and a rule group, and an S3 bucket.

From a checkout of the source:

```
cd integrations/aws-waf
./deploy.sh --region <region>
```

The script makes a private S3 bucket for the package's files if it does not exist (`<NamePrefix>-artifacts-<account>-<region>`), packages the template, deploys the stack (`labrea-waf`, or the name you give with `--stack`) and prints the outputs. Give parameters after the flags, as `NAME=VALUE`:

| Parameter | Default | What |
|---|---|---|
| `NamePrefix` | `labrea` | The start of each resource name |
| `WafScope` | `REGIONAL` | `REGIONAL` or `CLOUDFRONT` |
| `RuleAction` | `COUNT` | `COUNT` or `BLOCK` |
| `BlockWhich` | `lured` | `lured` or `all` |
| `MinConfidence` | `60` | The lowest confidence that is blocked, 0 to 100 |
| `AllowList` | empty | CIDRs that are never blocked, with commas between them |
| `MaxAddresses` | `10000` | The most addresses in each IP set, 1 to 10,000 |
| `AlarmTopicArn` | empty | An SNS topic for the alarms |

`REGIONAL` scope is for an Application Load Balancer, API Gateway and the other regional resources, in the stack's region. `CLOUDFRONT` scope is for CloudFront, and the stack must be in `us-east-1`. `BlockWhich=lured` blocks only addresses with the lure mark, and `all` blocks every address in the feed. Without `AlarmTopicArn`, the alarms notify nobody.

Do not change `NamePrefix` or `WafScope` on a stack that your web ACL uses. A new value makes a new rule group and new IP sets. Your web ACL keeps the old rule group, and the receiver no longer updates its IP sets, so it goes on counting or blocking an old list. To change them, deploy a second stack with another `--stack` name, put its rule group in your web ACL in place of the old one, then delete the old stack.

The outputs:

| Output | What |
|---|---|
| `CollectionUrl` | The value for La Brea's `-feed-push-url` |
| `TokenSecretArn` | The secret that holds the token |
| `TokenCommand` | An AWS CLI command that prints the token |
| `RuleGroupArn` | The rule group to add to your web ACL |
| `IPv4SetArn`, `IPv6SetArn` | The two IP sets |

### Connect La Brea

On a host set up with `install.sh`:

1. On your machine, run the `TokenCommand` output. It prints the token.
2. On the La Brea host, run `sudoedit /etc/labrea/secrets.env` and add the line `LABREA_FEED_PUSH_TOKEN=<the token>`.
3. Run `sudoedit /etc/labrea/labrea.conf` and add `-feed-push-url=<CollectionUrl>` to `LABREA_FLAGS`.
4. Open the path to the receiver (below).
5. Run `sudo systemctl restart labrea`. The status page shows how the push is doing.

In Docker, set `LABREA_FEED_PUSH_TOKEN` in the shell or in `.env`, add `- -feed-push-url=<CollectionUrl>` to the `command` list in `compose.yaml`, and run `docker compose up -d`.

The push URL changes only on the command line, never in the status page's Settings view. The first push sends the whole feed. After that, La Brea sends only what changed, also after a restart.

### Open the path to the receiver

La Brea must reach the function URL over HTTPS. The function URL is a host name on the internet, and AWS can change its addresses. A host set up with `install.sh` makes no DNS queries, and its firewall drops new outbound traffic, so the push fails until you open a path. Choose one of these:

- **Pin the addresses.** On your machine, look up the function URL's host name (`dig +short <host>`). On the La Brea host, add a line to `/etc/hosts` for each address. After a reboot, make sure that the lines are still there: cloud-init can write `/etc/hosts`. In the firewall file, in the output chain under `# rules you add`, add a rule with those addresses. The firewall file is `/etc/nftables.conf` on Ubuntu and `/etc/sysconfig/nftables.conf` on Amazon Linux (`install.sh` uses the file that the nftables service loads):

  ```
  ip daddr { 203.0.113.20, 203.0.113.21 } tcp dport 443 meta skuid "labrea" accept
  ```

  Load it with `sudo nft -c -f <firewall file> && sudo systemctl reload nftables`. Then add an outbound rule for TCP 443 to each address in the security group of the interface that has the default route (on a host from `deploy/ec2.sh`, `<NAME>-tarpit`). When AWS changes the addresses, the push fails and the status page shows it. Do these steps again with the new addresses. La Brea keeps what it could not send, and sends it when the path is open again.
- **Let the host look up the name.** In the firewall file, allow the host's DNS queries to the VPC's DNS server, and TCP 443 to any address for the `labrea` user. Add an outbound rule for TCP 443 in the security group. This keeps working when the addresses change. La Brea itself connects only to the hosts of its outbound URLs, but the firewall no longer holds it to them.

In Docker, `deploy/docker-egress.sh` drops new outbound connections from the container. Add an accept line for each address above the drop, as the script's comments show.

## Add the rule group to your web ACL

The stack does not change your web ACL. Add the rule group yourself:

1. Open [Web ACLs](https://console.aws.amazon.com/wafv2/homev2/web-acls) in the AWS WAF console, in the stack's region. For `CLOUDFRONT` scope, choose Global (CloudFront). Open the web ACL that protects your resources. If you have none, create one and associate your resources with it.
2. Add a rule that uses a rule group, and choose the rule group of the `RuleGroupArn` output from your own rule groups. Give the rule a name, for example `labrea`.
3. Do not override the rule group's action. The `RuleAction` parameter sets it.
4. Give the rule a priority that comes before every rule that allows traffic, and save.

With the AWS CLI, `aws wafv2 get-web-acl` gives the web ACL's rules and its lock token. Add this rule to the list, with a priority that no other rule uses, and send the whole list back with `aws wafv2 update-web-acl`. That command replaces all the rules, so keep the rules that are there:

```
{
  "Name": "labrea",
  "Priority": 0,
  "Statement": {"RuleGroupReferenceStatement": {"ARN": "<RuleGroupArn>"}},
  "OverrideAction": {"None": {}},
  "VisibilityConfig": {
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "labrea"
  }
}
```

## Count first, then block

The stack starts with `RuleAction=COUNT`: the web ACL counts the requests from the addresses and lets them through. For some days, look at the rule group's metrics in CloudWatch and at the web ACL's sampled requests. If no real user shows up there, change to block:

```
./deploy.sh --region <region> RuleAction=BLOCK
```

Give the same `--region`, and the same `--stack` if you gave one, as at the first deploy. With another region or another name, the script makes a second stack, and the first one goes on counting. At the end of each deploy, the script prints this command with the region and the stack it used. The other parameters keep their values. To go back, deploy again with `RuleAction=COUNT`.

A change that blocks fewer addresses (`BlockWhich=lured`, a higher `MinConfidence`, a new `AllowList` network) applies at the next sweep, within 15 minutes. A change that blocks more (`BlockWhich=all`, a lower `MinConfidence`) adds an address only when La Brea sends a new version of its indicator, because La Brea sends only new and changed objects. A network taken out of `AllowList` applies at the next sweep.

## Limits and notes

- An IP set holds at most 10,000 addresses (`MaxAddresses`, for each set). Past that, the receiver keeps the addresses with the highest confidence, then the latest expiry, and counts the rest in the `DroppedByCap` metric. One alarm watches that metric and one watches the receiver's errors. Set `AlarmTopicArn` to get their notifications.
- The feed also gives `x_labrea_zero_day` to the address indicators of a [0-Day adversary]({{ '/status-page/' | relative_url }}#0-day-adversaries). The receiver does not use it: `BlockWhich` is `lured` or `all`.
- The lure mark needs a La Brea release that sends `x_labrea_lure`. An older release sends no mark, so with `BlockWhich=lured` nothing is blocked. After the upgrade, a lure login from before the upgrade does not give the `credential` mark.
- An address can be shared: cloud egress, carrier-grade NAT, VPN and Tor exits. A lured adversary can have the same address as some of your real users. Count first, and put your own networks and those of your partners in `AllowList`.
- `CLOUDFRONT` scope needs the stack in `us-east-1`. The template refuses all other regions.
- La Brea pushes to one collection, so one stack serves one scope in one region.
- The feed reports only hostile adversaries, and the receiver uses only their single addresses. It ignores networks and all other indicators.

## Remove

1. Take the rule out of each web ACL that uses the rule group. AWS WAF does not delete a rule group that a web ACL uses, so the stack delete fails until you do.
2. Delete the stack: `aws cloudformation delete-stack --stack-name labrea-waf --region <region>`, or in the [CloudFormation console](https://console.aws.amazon.com/cloudformation/home#/stacks).
3. On La Brea, remove `-feed-push-url` and `LABREA_FEED_PUSH_TOKEN`, close the path you opened, and restart it.
4. The S3 bucket for the package's files stays. Empty it and delete it if you will not deploy again.

## Cost

The receiver's cost depends on how many addresses it keeps. It is lowest with `BlockWhich=lured`, where the table holds only the lured adversaries. AWS charges for these parts:

- Lambda: one call for each push (at most one a minute) and for each sweep (every 15 minutes).
- DynamoDB on-demand: a write for each address indicator in a push, and a read of the whole table after each push that has address indicators and at each sweep. This part grows with the table. With `BlockWhich=all` and full IP sets, each read of the table is thousands of records.
- Secrets Manager: one secret, charged each month, and its reads.
- CloudWatch: two alarms, three custom metrics (`DroppedByCap`, `Blocked4` and `Blocked6`) and the receiver's logs.

See the pricing of [Lambda](https://aws.amazon.com/lambda/pricing/), [DynamoDB](https://aws.amazon.com/dynamodb/pricing/on-demand/), [Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/) and [CloudWatch](https://aws.amazon.com/cloudwatch/pricing/). AWS WAF charges for each web ACL, for the rules and rule groups in it, and for the requests it inspects: see [AWS WAF pricing](https://aws.amazon.com/waf/pricing/). Prices change, so check the AWS pricing pages before you budget.
