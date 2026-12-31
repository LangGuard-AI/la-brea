# La Brea feed to AWS WAF

This package puts the addresses in La Brea's threat feed into AWS WAF IP sets, about a minute
after La Brea sees them. By default it lists only adversaries that came in through a lure
(a lure kit credential or the 404 seep). Other scanners are not listed. Full guide, with a
diagram: <https://labrea.langguard.ai/aws-waf/>.

La Brea pushes its STIX 2.1 feed over TAXII 2.1 every minute (`-feed-push-url`). This stack
receives it in your AWS account:

- a Lambda function URL that serves a write-only TAXII 2.1 collection and checks a token,
- a DynamoDB table of the address indicators (newest version of each),
- two WAF IP sets (IPv4 and IPv6) that the function keeps up to date,
- a WAF rule group with one rule for each IP set. It counts (default) or blocks,
- a sweep every 15 minutes that removes expired addresses, and two CloudWatch alarms.

## Deploy

You need the AWS CLI v2 and credentials that can create these resources.

```sh
./deploy.sh --region us-east-1                      # REGIONAL scope: ALB, API Gateway, ...
./deploy.sh --region us-east-1 WafScope=CLOUDFRONT  # CloudFront: us-east-1 only
```

`deploy.sh` makes a private bucket `<NamePrefix>-artifacts-<account>-<region>` for the code,
deploys the stack (default name `labrea-waf`, change it with `--stack`), and prints the outputs.
Other parameters go as `Name=Value`: `RuleAction` (COUNT or BLOCK), `BlockWhich` (lured or all),
`MinConfidence` (default 60), `AllowList` (CIDRs never listed), `MaxAddresses` (default 10000,
the WAF limit per IP set), `AlarmTopicArn` (an SNS topic for the alarms), `NamePrefix`. Run the
script again to change a value, with the same `--region` (and `--stack`, if you gave one): with
another region or name it makes a second stack. A value you do not give stays as it is. The
script prints the command to run again at the end of each deploy.

Without the script:

```sh
aws cloudformation package --template-file template.yaml --s3-bucket <bucket> --output-template-file packaged.yaml
aws cloudformation deploy --template-file packaged.yaml --stack-name labrea-waf \
  --capabilities CAPABILITY_IAM CAPABILITY_AUTO_EXPAND
```

## Connect La Brea

1. Read the token: run the `TokenCommand` output.
2. On the La Brea host, add `LABREA_FEED_PUSH_TOKEN=<token>` to `/etc/labrea/secrets.env`
   (root only), add `-feed-push-url=<CollectionUrl output>` to `LABREA_FLAGS` in
   `/etc/labrea/labrea.conf`, then run `sudo systemctl restart labrea`.
3. La Brea must reach the function URL over HTTPS (TCP 443). If its egress is locked, allow it.
4. The status page shows the push's health. The function's log shows each POST and the
   addresses it adds and removes.

## Add the rule group to your web ACL

Add the `RuleGroupArn` output to your web ACL (same scope and region) as a rule group rule, with
no override. It counts first. When the counts look right, run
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
- Do not change `NamePrefix` or `WafScope` on a stack in use. A new value makes a new rule group
  and new IP sets; the web ACL keeps the old rule group, whose IP sets then stay as they are. To
  change them, deploy a second stack (`--stack`), swap the rule group in the web ACL, then delete
  the old stack.
- Shared addresses (cloud egress, carrier NAT) can be listed. Use `AllowList` for your own.
- To remove: take the rule group out of every web ACL, then delete the stack and the bucket.

## Test

```sh
python3 -m unittest discover -s tests -v   # standard library only
python3 local/shim.py --port 8443 --token test --state /tmp/sets.json   # local receiver, fake AWS
```

License: Apache-2.0 (see LICENSE).
