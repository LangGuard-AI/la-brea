# Deploy La Brea on EC2 with deploy/ec2.sh

`deploy/ec2.sh` creates the layout in [aws.md](aws.md) with the AWS CLI, in a new Virtual Private
Cloud (VPC) of its own. The instance installs La Brea at first boot with the package from
`deploy/package.sh` and `install.sh`.

## Isolation

La Brea is a deception server that attackers are invited to probe.

- Run it in its own AWS account. Keep that account away from your other systems: no VPC peering, no
  Transit Gateway, no VPN into your other networks, and no credentials or IAM roles that reach them.
- The script makes a new VPC with no peering. The instance has no IAM role.
- The script deletes the security groups' outbound rules. `nftables.conf` drops new outbound traffic
  on the host.

## Prerequisites

On your machine, in a checkout of this repository:

- AWS CLI v2, signed in to the deployment account. The `ssh` command needs v2 for
  `aws ec2-instance-connect open-tunnel`.
- Go 1.24.7 or later (`go.mod`) and git. `package.sh` builds the binary from the last commit.
- Permissions for EC2 (VPC, subnets, route tables, gateways, endpoints, security groups, network
  interfaces, Elastic IPs, instances, `ec2-instance-connect:OpenTunnel`), `ssm:GetParameter`, and
  read, write and delete on the S3 bucket.

## Inputs

| Variable | Required | Value |
|---|---|---|
| `AWS_REGION` | yes | Region for every resource. |
| `S3_BUCKET` | yes, for `up` | An existing bucket in `AWS_REGION`. The script uploads the package to `labrea-deploy/<NAME>/` and deletes it after install. |
| `KEY_NAME` | yes, for `up` | An existing EC2 key pair. It is the only way into the instance over SSH. |
| `KEY_FILE` | yes, for `ssh` | The private key of `KEY_NAME`. |
| `NAME` | no | Default `labrea`. Tags every resource (`labrea-deploy=<NAME>`). One deployment for each name and region. |
| `INSTANCE_TYPE` | no | Default `t4g.small` (Graviton, arm64). The script builds the package for the type's architecture. |
| `AZ` | no | Availability Zone. Default: the first zone that offers `INSTANCE_TYPE`. |
| `LABREA_SSH=1` | no | Let the public plan serve the tarpit's SSH on port 22 of the public address (Ports, below). The host's sshd moves to the management address. |
| `LABREA_DOMAIN_TLD` | no | Top-level domain (TLD) of a domain you registered for the company (`-domain-tld`). |
| `LABREA_DNS_ZONE` | no | The Active Directory (AD) zone label under the company's domain (`-dns-zone`). Default `corp`. |
| `LABREA_FLOOR` | no | The floor (`-floor`): no reply, error, reset or close on a tarpit listener comes sooner. A Go duration, more than 0 s and at most 10 s, e.g. `1s`. Default `750ms` (750 ms to 937.5 ms with jitter). The script checks it before it creates anything. |
| `LABREA_SENSOR` | no | This sensor's name (`-sensor`), e.g. `eu-west-1a`: the `sensor` field of every telemetry event and the feed's identity name. Letters, digits, `.`, `_` and `-`, at most 64. The script checks it before it creates anything. |
| `ASN_DB` | no | The IP-to-ASN table you downloaded, `ip2asn-combined.tsv.gz` (The ASN table, below). The package holds it, and `install.sh` installs it and adds `-asn-db`. The script checks that it is a whole gzip file before it creates anything. |
| `LABREA_SEEP_ADDRS` | no | The seep sites' egress IPv4 addresses, comma separated (aws.md, Seep sites). One `<NAME>-tarpit` rule each for TCP 9443, the private seep listener, and `LABREA_SEEP=1` for `install.sh`. Unset, turn seep on later on the status page (Settings, Seep) and add the security group rules it shows. |

To change the floor on a running instance, edit `-floor` in `LABREA_FLAGS` in
`/etc/labrea/labrea.conf` (add `-floor=1s` if it is not there), then run
`sudo systemctl restart labrea`. Or run a newer package's `install.sh` with `LABREA_FLOOR=<value>`:
it adds or replaces `-floor` and keeps the other flags. Check the floor in use in the start log:
`journalctl -u labrea -o cat | grep 'with jitter'` shows, for example,
`floor 750ms (to 937.5ms with jitter)`. The status page shows it as "Reply floor".

The script sets no API keys or tokens. `install.sh` writes a new `LABREA_ADMIN_TOKEN` and
`LABREA_LURE_KEY` to `/etc/labrea/secrets.env` on the instance (root only). Add other keys there
(`LABREA_MODEL_KEY`, `LABREA_OTX_KEY`, `LABREA_EXPORT_TOKEN`, `LABREA_FEED_TOKEN`), then run
`sudo systemctl restart labrea`. A model gateway, collector or webhook also needs an outbound rule in
the security group and in `nftables.conf` (README, Deploy). The 0-Day check (`LABREA_OTX_KEY`)
needs `otx.alienvault.com` pinned in `/etc/hosts`, and TCP 443 to its addresses allowed in both
(README, The 0-Day check). For a model on Amazon Bedrock, follow
Model fallback on Bedrock, below.

## The ASN table (optional)

With iptoasn.com's IP-to-ASN table, the threat intelligence feed gives each address its AS and
hosting provider, and the `tpl` and `rdp` cluster rules link within one AS. Without it, the feed has
no AS data and those rules link within one /16 (README, Threat intelligence feed). The instance has
no egress, so you download the table on your machine and the package takes it to the instance.

1. In the checkout, download it (public domain, about 11 MB) and check that it is whole:

   ```
   curl -fsSL -o ip2asn-combined.tsv.gz https://iptoasn.com/data/ip2asn-combined.tsv.gz
   gzip -t ip2asn-combined.tsv.gz
   ```

   `.gitignore` keeps `ip2asn*` out of git. Never commit the table.
2. Run `up` with `ASN_DB=ip2asn-combined.tsv.gz` (Run, below). `package.sh` puts the table in the
   package as `asn/ip2asn.tsv.gz`.
3. `install.sh` checks the table with labrea's own parser before it changes anything, installs it
   as `/var/lib/labrea/ip2asn.tsv.gz` (mode 0644, so the `labrea` user reads it) and adds
   `-asn-db=/var/lib/labrea/ip2asn.tsv.gz` to `LABREA_FLAGS` in `/etc/labrea/labrea.conf` when that
   has no `-asn-db`. An `-asn-db` that is there stays as it is.
4. Check that it loaded, on the instance: `journalctl -u labrea -o cat | grep 'ASN table'` shows, for
   example, `ASN table /var/lib/labrea/ip2asn.tsv.gz: 584893 ranges`.
5. Refresh it about once a month: download it again and upgrade with `ASN_DB` set (Upgrade, below).
   An upgrade replaces the installed table only with a newer one (by file time: a download's time
   is when you made it). A package without a table keeps the installed table and flag.

## Run

```
export AWS_REGION=us-east-1 S3_BUCKET=my-deploy-bucket KEY_NAME=labrea-admin
ASN_DB=ip2asn-combined.tsv.gz deploy/ec2.sh up    # without the ASN table: deploy/ec2.sh up
```

`up` does these steps:

1. Builds the package for the instance type's architecture (with the ASN table when `ASN_DB` is
   set), uploads it to S3 and makes a presigned URL that is valid for 1 hour.
2. Creates the VPC (`10.0.0.0/16`), an internet gateway, a public subnet (`10.0.1.0/24`) with a route
   to the gateway and a private subnet (`10.0.2.0/24`) with local routes only, both in one zone.
   Creates an S3 gateway endpoint on the public subnet's route table. Its policy allows only
   `s3:GetObject` on the package.
3. Creates three security groups, all without outbound rules except where shown:
   - `<NAME>-tarpit`: the whole public pool (Ports, below; TCP 22 later, step 8), from `0.0.0.0/0`.
     During the first boot only, outbound TCP 443 to the S3 prefix list.
   - `<NAME>-admin`: TCP 22 from the Instance Connect Endpoint.
   - `<NAME>-eice`: outbound TCP 22 to `<NAME>-admin`.
4. Creates an EC2 Instance Connect Endpoint (EICE) in the private subnet. You reach the management
   interface through it. Nothing on the internet can route to that interface.
5. Creates two elastic network interfaces (ENIs): tarpit `10.0.1.10` in the public subnet, management
   `10.0.2.10` in the private subnet. Allocates an Elastic IP.
6. Starts Ubuntu 24.04 with both ENIs, the key pair, no IAM role and Instance Metadata Service
   version 2 (IMDSv2) required with hop limit 1. The user data downloads the package through the S3
   endpoint, checks its SHA-256 against the package that was built, and runs `install.sh` with `LABREA_PUBLIC_IP=10.0.1.10`, `LABREA_ADMIN_IP=10.0.2.10` and
   `LABREA_DNS_ADDR=<Elastic IP>`.
7. Associates the Elastic IP with the tarpit ENI.
8. Waits up to 15 minutes until port 80 on the Elastic IP accepts connections. Then deletes the
   temporary S3 outbound rule and the package in S3. If `up` fails or is stopped after the upload,
   it deletes these two then too. With `LABREA_SSH=1`, it opens TCP 22 on `<NAME>-tarpit` only
   now: until `install.sh` has moved the host's sshd to the management address, port 22 on the
   public address is the host's own sshd.
9. Waits for the endpoint, then prints the public address and the commands to use.

If `up` fails, run `deploy/ec2.sh down` to delete what it created, then run `up` again.

## Ports

The same open ports on every deployment would be a fingerprint. So each deployment serves a subset
of one pool of common ports, chosen by its seed (the public plan, `labrea -public-plan`). The pool,
on the Elastic IP (`<NAME>-tarpit` opens all of it, from anywhere):

| Port | Service (install.sh flag) | In the plan |
|---|---|---|
| TCP 80 | web site (`-listen`) | always |
| TCP 3389 | Remote Desktop Protocol, RDP (`-rdp-listen`) | in about 70% of deployments |
| TCP 443 | vCenter web client, TLS (`-plugin-listen vcenter=`, vcenter-vmdir); or the site's HTTPS (`-tls-listen`, `LABREA_SITE_TLS=1`) | vCenter: about 50%, never with the site's HTTPS; the site's HTTPS: always when it is on |
| TCP and UDP 53 | DNS for the AD zone (`-dns-listen`) | about 65%, only with a public `LABREA_DNS_ADDR` (`ec2.sh` gives the Elastic IP) |
| TCP 22 | SSH (`-ssh-listen`) | about 70%, only with `LABREA_SSH=1` |
| TCP 3000 or 8080 | the payout rules API, Node.js (`rules=`, node-rules-runner) | about 55%; 3000 more often |
| TCP 5173 or 3000 | the Vite dev server (`vite=`, vite-dev-server) | about 55%; 5173 more often |

At least two services besides the site are on when two or more are available, and two never share
a port. The same seed always gives the same plan. The host drops the pool's other ports on the
tarpit address, with no answer and no reset, as the security group drops every port it does not
open: `install.sh` writes `/etc/labrea/nftables.d/public.nft` from `labrea.conf` on each run, the
service writes it again and loads it at each start (`ExecStartPre`, `/opt/labrea/public-start.sh`),
and the firewall file includes it. It never touches the management address or outbound traffic. Inside the
company each service keeps its own port: the rules API listens on 3000 on its host, and a public
8080 is a NAT forward to it; a Vite dev server on public 3000 names 3000 as its HMR port.

The instance's own TCP/IP stack is Linux's, with TTL 64. The site (also its HTTPS on 443, with
`LABREA_SITE_TLS=1`) and RDP pose as the Windows web server and DNS as the Windows DC, so the same file also has an output chain (type filter, hook
output, priority mangle) that sets `ip ttl` (on IPv6 `ip6 hoplimit`) to 128, Windows' value, on the
replies from those ports on the tarpit address, tcp and udp. SSH, vCenter, the rules API and Vite
pose as Linux hosts and keep 64. The ports come from `labrea -public-ports` (`windows-tcp=`,
`windows-udp=`), which reads each listener's host in the persona, so flags you pin by hand get the
same treatment. The chain changes only the TTL and accepts every packet: the egress rules stay as
they are. TTL alone does not pass p0f or `nmap -O`: the window size, MSS, TCP option order and
timestamps still show Linux (IMPROVEMENTS.md).

TCP 9443 is not in the pool. It is the private seep listener (aws.md, Seep sites): `<NAME>-tarpit`
opens it only to the seep sites' egress addresses (`LABREA_SEEP_ADDRS`). For a site added later on
the status page, the 404 seep card shows the `aws ec2 authorize-security-group-ingress` command for
each address; the page cannot change the security group itself.

To see the plan of an instance:

- the start log: `journalctl -u labrea -o cat | grep 'public services'` shows, for example,
  `public services: site tcp/80, vite tcp/3000, rdp tcp/3389, rules tcp/8080`;
- `-identity` (aws.md, DNS) prints the plan and the host each service poses as, and says so when the
  listener flags serve another set;
- the status page's Listeners table and map show what is served.

To re-plan, run a package's `install.sh` with `LABREA_PUBLIC_REPLAN=1` (Upgrade, below). It writes
the seed's plan in place of the listener flags (`-listen`, `-rdp-listen`, `-plugin-listen`,
`-ssh-listen`, `-dns-listen`, `-dns-dc-addr`) and keeps every other flag, `-public-ip` too. Without
it, an upgrade keeps the listener flags as they are.

`install.sh` also writes `-public-ip=<Elastic IP>` (from `LABREA_DNS_ADDR`, which `ec2.sh` sets, or
an older `-dns-dc-addr`), whether the plan serves DNS or not. The Elastic IP is on no interface of the
instance, so this flag is how La Brea knows it: a value that names it (a scanner's
`SSH-2.0-MGLNDD_<Elastic IP>_22` banner, a payload URL `http://<Elastic IP>:5173/...`) names the
sensor, and the feed never reports it.

To pin a set by hand, edit those flags in `LABREA_FLAGS` in `/etc/labrea/labrea.conf` and run
`sudo systemctl restart labrea`. The start writes the drop file again from the flags, so it follows
them with no `install.sh` run. Use only the pool's ports: the security group opens no other. An
upgrade keeps your flags.

These are ports a real company commonly leaves open. The company's other services get no listener on
the internet: the DC's SMB, Kerberos, LDAP, global catalog and WinRM, the Kubernetes API and kubelet,
and vCenter's appliance management (VAMI) and directory (vmdir). One address that shows them all reads
as a honeypot. An attacker reaches most of them from inside. With the SSH listener, its tunnels
(`ssh -L`) reach the DC's SMB, Kerberos, LDAP and WinRM, and VAMI and vmdir. The shells answer
`kubectl` and `curl` for the Kubernetes API and kubelet. The global catalog has no inside path.
Port 22 is one a company leaves open, but `ec2.sh` and `install.sh` open it only with `LABREA_SSH=1`,
since that moves the host's own sshd; without it there are no tunnels.

Every plug-in is on (`-enable-plugins=all` in `/etc/labrea/labrea.conf`), the gated and the off ones
too (README, gated plug-ins). The Drupal newsroom answers on port 80 by its own name, which
`-dns-records` lists with the site's. To run fewer, edit `-enable-plugins` and `-plugin-listen` there
and restart (remove a `-plugin-tls` entry of a service you take out); the security group can keep its
rules, since the start drops a pool port that no listener serves.

An instance installed before the public plan serves the old fixed set (80, 3389, 53, 443, 3000, 5173,
and 22 with `LABREA_SSH=1`) until you upgrade it with `LABREA_PUBLIC_REPLAN=1`, and its security
group has no TCP 8080 rule: add it (Upgrade, below).

An instance installed before that keeps its flags and its security group: `install.sh` writes
`labrea.conf` only on the first install, and on an upgrade warns about the flags below. To close the
other ports on it, remove `-smb-listen`,
`-kerberos-listen`, `-ldap-listen`, `-gc-listen`, `-winrm-listen`, `-k8s-api-listen`, `-kubelet-listen`
and the `vcenter-vami=`, `vmdir=` and `vmdir-ldaps=` entries of `-plugin-listen` from `LABREA_FLAGS`,
run `sudo systemctl restart labrea`, then delete their rules (TCP 445, 88, 389, 3268, 5985, 6443,
10250, 5480, 11711, 11712 and UDP 88) from `<NAME>-tarpit`.

On the management address `10.0.2.10` (`<NAME>-admin`): TCP 22 from the endpoint only. The status page
listens on `10.0.2.10:9090`. You reach it through an SSH tunnel, so no security group rule opens 9090.

## Check

```
curl -I http://<Elastic IP>/                    # the fake site answers
curl -m5 http://<Elastic IP>:9090/              # times out
KEY_FILE=~/.ssh/labrea-admin.pem deploy/ec2.sh ssh
```

`ssh` opens SSH to `ubuntu@10.0.2.10` through the endpoint and forwards `localhost:9090` to the status
page. In that session:

```
sudo systemctl status labrea nftables
sudo grep ADMIN_TOKEN /etc/labrea/secrets.env
journalctl -u labrea -o cat -f                  # telemetry
```

From your machine, while the session is open:

```
curl -H "Authorization: Bearer <token>" http://127.0.0.1:9090/api/status
```

If port 80 does not answer, read the boot log:
`aws ec2 get-console-output --instance-id <id> --latest --output text`.

Your own requests from outside are adversaries too. Add your address to `-operator-nets` in
`LABREA_FLAGS` in `/etc/labrea/labrea.conf` (for example `-operator-nets=own,198.51.100.7`), then run
`sudo systemctl restart labrea`, to log them as the operator's. Requests from the instance itself are
tagged without a change.

## Upgrade

`up` installs once. To upgrade the program, or to refresh the ASN table (about once a month), build
a new package and run its `install.sh` on the instance. It keeps `/etc/labrea` and `/var/lib/labrea`
(aws.md, Installing it from a package). On your machine, in the checkout (`arm64` for the default
`t4g.small`, `amd64` for an x86 `INSTANCE_TYPE`; `labrea` is the default `NAME`):

```
curl -fsSL -o ip2asn-combined.tsv.gz https://iptoasn.com/data/ip2asn-combined.tsv.gz
gzip -t ip2asn-combined.tsv.gz
pkg=$(ASN_DB=ip2asn-combined.tsv.gz ARCHES=arm64 deploy/package.sh | tail -n 1)
eice=$(aws ec2 describe-instance-connect-endpoints --region "$AWS_REGION" --output text \
  --filters Name=tag:labrea-deploy,Values=labrea --query 'InstanceConnectEndpoints[0].InstanceConnectEndpointId')
scp -i ~/.ssh/labrea-admin.pem -o HostKeyAlias=labrea-admin \
  -o ProxyCommand="aws ec2-instance-connect open-tunnel --region $AWS_REGION --instance-connect-endpoint-id $eice --private-ip-address 10.0.2.10" \
  "$pkg" ubuntu@10.0.2.10:
KEY_FILE=~/.ssh/labrea-admin.pem deploy/ec2.sh ssh
```

Then, in that session (the package's name is the last part of `$pkg`):

```
tar -xzf labrea-<version>-linux-arm64.tar.gz && sudo labrea-<version>-linux-arm64/install.sh
journalctl -u labrea -o cat | grep 'ASN table'
```

Leave out the two download lines and `ASN_DB` to upgrade without the table: the instance keeps the
table it has.

The first upgrade to a package with the public plan: run `install.sh` with `LABREA_PUBLIC_REPLAN=1`
so the instance gets its plan, and add TCP 8080 to `<NAME>-tarpit` on your machine:

```
sudo LABREA_PUBLIC_REPLAN=1 labrea-<version>-linux-arm64/install.sh
journalctl -u labrea -o cat | grep 'public services'
```

```
NAME=labrea   # as given to ec2.sh
sg=$(aws ec2 describe-security-groups --region "$AWS_REGION" --output text \
  --filters "Name=tag:labrea-deploy,Values=$NAME" "Name=group-name,Values=$NAME-tarpit" --query 'SecurityGroups[0].GroupId')
aws ec2 authorize-security-group-ingress --region "$AWS_REGION" --group-id "$sg" \
  --ip-permissions 'IpProtocol=tcp,FromPort=8080,ToPort=8080,IpRanges=[{CidrIp=0.0.0.0/0}]'
```

The re-plan reads the DNS address from `-dns-dc-addr` in `labrea.conf` (or `LABREA_DNS_ADDR`), and
lets the plan serve SSH when the host's sshd already moved (`LABREA_SSH=1` at the install). It prints
`public services: ...`; the drop file follows at once.

This version changes a comment in `nftables.conf` (the Bedrock rule, below), not its rules. An
upgrade keeps your firewall file and puts the new one beside it as `/etc/nftables.conf.labrea-new`.
What else an operator sees change (new flags, log and status lines, event fields, NemesIIS and
shell behaviour, model cost) is listed in README, Deploy, AWS EC2, "Upgrading to the Messages API
and NemesIIS fixes".

## Model fallback on Bedrock (optional)

The shell's model fallback (README, The model fallback) can use a model on Amazon Bedrock. This guide
uses a low-cost open model through the OpenAI-compatible Chat Completions API (`-model-api=chat`) on
Bedrock's `bedrock-mantle` endpoint, at `https://bedrock-mantle.<region>.api.aws/v1/chat/completions`.
The instance keeps no IAM role and signs no requests, so it sends a Bedrock API key (a bearer token)
that allows inference with one model only.
The calls go to a VPC interface endpoint at a fixed private address in the private subnet, never
through the internet gateway. The host firewall lets only the `labrea` user reach that one address,
on port 443. The host still makes no DNS queries.

The facts here were checked against the AWS documentation and the AWS Price List on 2026-12-28.
Steps marked **Verify** are not covered by those documents, or the documents disagree: check them at
the first setup.

### 1. Choose the model

Use a model that serves Chat Completions on `bedrock-mantle` and whose lifecycle is Active. The four
models below do, In-Region in `us-east-1`, under `/v1`, and they need no AWS Marketplace
subscription. The prices are per 1M input and output tokens in `us-east-1` (AWS Price List,
2026-12-23). `bedrock-mantle` serves these models In-Region only, and `bedrock-runtime` charges the
same. Give the model its `LABREA_MODEL_BODY` line from this table (step 4):

| Model | `-model` | Price, in / out | `LABREA_MODEL_BODY` |
| --- | --- | --- | --- |
| NVIDIA Nemotron Nano 3 30B (recommended) | `nvidia.nemotron-nano-3-30b` | $0.06 / $0.24 | `LABREA_MODEL_BODY='{"reasoning_effort":"none"}'` |
| OpenAI gpt-oss-20b | `openai.gpt-oss-20b` | $0.07 / $0.30 | `LABREA_MODEL_BODY='{"reasoning_effort":"low"}'` |
| NVIDIA Nemotron 3 Super 120B | `nvidia.nemotron-super-3-120b` | $0.15 / $0.65 | `LABREA_MODEL_BODY='{"reasoning_effort":"none"}'` |
| OpenAI gpt-oss-120b | `openai.gpt-oss-120b` | $0.15 / $0.60 | `LABREA_MODEL_BODY='{"reasoning_effort":"low"}'` |

The answer to a command gets 600 tokens, reasoning included. A Windows PowerShell script, a dropped
program or an assembly call gets 2000, because its answer can also write files. A
`max_completion_tokens` in `LABREA_MODEL_BODY` can raise these limits, never lower them. The Nemotron
models turn reasoning off with `none`, so all the tokens go to the answer. The gpt-oss models always
reason (`low` is the least), and the reasoning uses part of the limit. If the `"err"` of `model`
events names `finish_reason` `length` (step 4), raise the limit:
`LABREA_MODEL_BODY='{"reasoning_effort":"low","max_completion_tokens":1000}'`. That raises only the
600-token limit of a command. For cuts on a Windows script, a program or an assembly call, give a
number above 2000, which raises every call. On `bedrock-mantle` the reasoning comes back in a field
of its own, which La Brea does not read.

Start with Nemotron Nano 3 30B, the cheapest. A 120B model costs about 2.5 times as much: change to
one if many answers are dropped (`model` events with no `"err"` and no `"accepted":true`).

The AWS model card gives a model's lifecycle. Nemotron Nano 3 30B and both gpt-oss models are past
their "EOL no sooner than" date (for Nemotron 3 Super 120B, that date is 2027-03-11), so AWS can make
them Legacy at any time. Check the card at setup and from time to time. If the model becomes Legacy,
change to another one before the account loses access: `model` and `put-user-policy` in step 3,
`-model` and the body in step 4.

Models that are not in the table:

- Amazon Nova, Meta Llama and the older Mistral models (Mistral 7B, Mixtral, Mistral Small) do not
  serve Chat Completions, only Converse and InvokeModel, which La Brea does not speak.
- Other low-cost models that serve Chat Completions (Gemma 3 4B, Ministral 3B, Nemotron Nano 2 9B,
  GLM 4.7 Flash) are Legacy. AWS does not open a Legacy model to new customers, and an account
  that does not call one for 15 days can lose access to it. A honeypot can be quiet for that long.
- Gemma 4 E2B ($0.04 / $0.08, Active) is a 2B model that reasons at length by default, and
  `bedrock-mantle` serves it under `/openai/v1`, not `/v1`.

This guide covers `bedrock-mantle` only. `bedrock-runtime`, which AWS recommends for new
applications, serves the same models at `/openai/v1/chat/completions` (the gpt-oss IDs end in `-1:0`
there), but its endpoint service, IAM actions and key policy are different. It also puts the
reasoning of gpt-oss in the reply's text as
`<reasoning>...</reasoning>`, a block that La Brea removes.

Claude models on Bedrock also work, at a higher price, through Anthropic's Messages API on
`bedrock-mantle`. For Claude Haiku 5.5, the flags of step 4 are
`-model-url=https://bedrock-mantle.us-east-1.api.aws/anthropic/v1 -model-api=messages
-model=anthropic.claude-haiku-5-5 -model-key-header=bearer`, with
`LABREA_MODEL_BODY='{"thinking":{"type":"disabled"}}'` (README, The model fallback, gives the bodies
of other Claude models). Steps 2 and 5 do not change. In step 3, set `model` to the Claude model ID.
The check then calls `https://bedrock-mantle.$AWS_REGION.api.aws/anthropic/v1/messages` with the
header `anthropic-version: 2023-06-01`, `max_tokens` in place of `max_completion_tokens` and no
`reasoning_effort`, and its second call names another Claude model, such as
`anthropic.claude-haiku-4-5`. The first call passes when the reply's `content[0].text` holds the
JSON object and `stop_reason` is `end_turn`.

**Verify** that the Claude model is served on `bedrock-mantle` in your Region: the Claude
documentation lists `us-east-1`, but the AWS model card for Claude Haiku 5.5 lists `bedrock-mantle`
in `us-gov-west-1` only. Claude Haiku 4.5, Claude Sonnet 5 and Claude Opus 4.8, among others, are
open to every Bedrock account; for the others, see Model access in the Bedrock console.

**Verify** that the model answers on `bedrock-mantle` in your Region before step 2. The AWS model
cards list all four models In-Region on `bedrock-mantle` in `us-east-1`. The check in step 3 calls
the public `bedrock-mantle` URL from your machine: do step 3 first, so that the endpoint of step 2,
which bills by the hour, is made only for a model that answers.

**Verify** that the model takes the request fields: `max_completion_tokens`, which La Brea sends,
and the `reasoning_effort` value of its body. The AWS documents give these fields for Chat
Completions, but no call checked them for each model. The check in step 3 sends both. An HTTP 400
that names `max_completion_tokens` means that the model wants `max_tokens`: add
`"max_completion_tokens":null,"max_tokens":600` to the body. An HTTP 400 that names
`reasoning_effort` means that the value is wrong for that model.

### 2. The VPC interface endpoint

On your machine, in the checkout, with `AWS_REGION` set as for `up`:

```
NAME=labrea   # as given to ec2.sh
f="Name=tag:labrea-deploy,Values=$NAME"
vpc=$(aws ec2 describe-vpcs --region "$AWS_REGION" --output text --filters "$f" --query 'Vpcs[0].VpcId')
adm=$(aws ec2 describe-subnets --region "$AWS_REGION" --output text --filters "$f" \
  "Name=cidr-block,Values=10.0.2.0/24" --query 'Subnets[0].SubnetId')
sg_admin=$(aws ec2 describe-security-groups --region "$AWS_REGION" --output text --filters "$f" \
  "Name=group-name,Values=$NAME-admin" --query 'SecurityGroups[0].GroupId')
```

Choose a free address in the private subnet. This guide uses `10.0.2.20`. AWS keeps `.0` to `.3` and
`.255`, the management interface is `10.0.2.10`, and the Instance Connect Endpoint has one more. See
the addresses in use:

```
aws ec2 describe-network-interfaces --region "$AWS_REGION" --output text \
  --filters "Name=subnet-id,Values=$adm" --query 'NetworkInterfaces[].PrivateIpAddress'
```

A security group for the endpoint: TCP 443 in from the management interface only, nothing out. The
management interface's group gets TCP 443 out to it, and nothing else:

```
sg_br=$(aws ec2 create-security-group --region "$AWS_REGION" --output text --vpc-id "$vpc" \
  --group-name "$NAME-bedrock" --description "Bedrock endpoint: HTTPS from the La Brea management interface" \
  --tag-specifications "ResourceType=security-group,Tags=[{Key=Name,Value=$NAME-bedrock},{Key=labrea-deploy,Value=$NAME}]" \
  --query GroupId)
aws ec2 revoke-security-group-egress --region "$AWS_REGION" --group-id "$sg_br" \
  --ip-permissions 'IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0}]'
aws ec2 authorize-security-group-ingress --region "$AWS_REGION" --group-id "$sg_br" \
  --ip-permissions "IpProtocol=tcp,FromPort=443,ToPort=443,UserIdGroupPairs=[{GroupId=$sg_admin}]"
aws ec2 authorize-security-group-egress --region "$AWS_REGION" --group-id "$sg_admin" \
  --ip-permissions "IpProtocol=tcp,FromPort=443,ToPort=443,UserIdGroupPairs=[{GroupId=$sg_br}]"
```

Private DNS on the endpoint needs DNS hostnames on the VPC, which `ec2.sh` leaves off. The host makes
no DNS queries, but with private DNS the endpoint serves the service's own name, the documented way:

```
aws ec2 modify-vpc-attribute --region "$AWS_REGION" --vpc-id "$vpc" --enable-dns-hostnames '{"Value":true}'
```

The endpoint (service `com.amazonaws.<region>.bedrock-mantle`), at the fixed address, with a policy
that allows Bedrock inference only:

```
vpce=$(aws ec2 create-vpc-endpoint --region "$AWS_REGION" --output text --vpc-id "$vpc" \
  --vpc-endpoint-type Interface --service-name "com.amazonaws.$AWS_REGION.bedrock-mantle" \
  --subnet-ids "$adm" --subnet-configurations "SubnetId=$adm,Ipv4=10.0.2.20" \
  --security-group-ids "$sg_br" --private-dns-enabled \
  --policy-document '{"Statement":[{"Effect":"Allow","Principal":"*","Action":["bedrock-mantle:CreateInference","bedrock-mantle:CallWithBearerToken"],"Resource":"*"}]}' \
  --tag-specifications "ResourceType=vpc-endpoint,Tags=[{Key=Name,Value=$NAME-bedrock},{Key=labrea-deploy,Value=$NAME}]" \
  --query VpcEndpoint.VpcEndpointId)
echo "$vpce"
aws ec2 describe-vpc-endpoints --region "$AWS_REGION" --output text --vpc-endpoint-ids "$vpce" \
  --query 'VpcEndpoints[0].State'      # again until it says available
aws ec2 describe-network-interfaces --region "$AWS_REGION" --output text \
  --filters "Name=subnet-id,Values=$adm" "Name=addresses.private-ip-address,Values=10.0.2.20" \
  --query 'NetworkInterfaces[0].RequesterManaged'      # True: the endpoint has 10.0.2.20
```

**Verify** that `create-vpc-endpoint` takes `--subnet-ids` beside `--subnet-configurations` (both
name the same subnet); if it refuses, leave out `--subnet-ids`.

### 3. The Bedrock API key

A long-term Bedrock API key belongs to an IAM user. Make a user for it that can call the one model
of step 1 and nothing else, then the key, valid for 90 days. `bedrock-mantle:CreateInference` takes
the condition key `bedrock-mantle:Model`, whose value is the model ID that `bedrock-mantle` uses (the
`-model` flag, step 4). `bedrock-mantle:CallWithBearerToken` does not take it, so it has a statement
of its own:

```
NAME=labrea   # as given to ec2.sh; AWS_REGION as for up
acct=$(aws sts get-caller-identity --output text --query Account)
model=nvidia.nemotron-nano-3-30b   # the model of step 1
policy=$(cat <<EOF
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":"bedrock-mantle:CreateInference",
  "Resource":"arn:aws:bedrock-mantle:$AWS_REGION:$acct:project/*",
  "Condition":{"StringEquals":{"bedrock-mantle:Model":"$model"}}},
 {"Effect":"Allow","Action":"bedrock-mantle:CallWithBearerToken","Resource":"*"}]}
EOF
)
aws iam create-user --user-name "$NAME-bedrock"
aws iam put-user-policy --user-name "$NAME-bedrock" --policy-name bedrock-inference --policy-document "$policy"
aws iam create-service-specific-credential --user-name "$NAME-bedrock" \
  --service-name bedrock.amazonaws.com --credential-age-days 90
```

`ServiceApiKeyValue` in the reply is the key: it is shown only once. `ServiceSpecificCredentialId`
names the key for renewal and deletion. Do not put the key in a file in the checkout or in your shell
history.

When you change the model, set `model` to the new ID and run `put-user-policy` again: it replaces
the policy. Until then the key is refused for the new model.

Check that the key works for the model and is refused for another model that the account can use
(here gpt-oss-120b; if step 1 chose it, name another). Set `effort` to the `reasoning_effort` of the
model's body (step 1). The calls go over the internet, from your machine:

```
read -rs KEY      # paste the key: it stays out of the history and the process list
effort=none       # the reasoning_effort of the model's body: none for Nemotron, low for gpt-oss
url="https://bedrock-mantle.$AWS_REGION.api.aws/v1/chat/completions"
ask='"messages":[{"role":"user","content":"Reply with the JSON object {\"stdout\": \"ok\", \"exit\": 0} and nothing else."}]'
printf 'Authorization: Bearer %s\n' "$KEY" | curl -sS -w '\n%{http_code}\n' -H @- -H 'content-type: application/json' \
  -d '{"model":"'"$model"'","max_completion_tokens":600,"reasoning_effort":"'"$effort"'",'"$ask"'}' "$url"
printf 'Authorization: Bearer %s\n' "$KEY" | curl -sS -o /dev/null -w '%{http_code}\n' -H @- -H 'content-type: application/json' \
  -d '{"model":"openai.gpt-oss-120b","max_completion_tokens":600,'"$ask"'}' "$url"
unset KEY
```

The first call prints the reply and `200`. In the reply, `choices[0].message.content` must hold the
JSON object, with nothing before it but white space or a `<think>` or `<reasoning>` block, and
`finish_reason` must be `stop`. The second call must not print `200`: a `403` is the key's policy
refusing the other model.

- **Verify**: limit the key to the endpoint. Add `"aws:SourceVpce":"<vpce id>"` to both statements:
  in the first, inside its `StringEquals` beside `bedrock-mantle:Model`; in the second, as
  `"Condition":{"StringEquals":{"aws:SourceVpce":"<vpce id>"}}`. Then a leaked key does not work
  from the internet. Run `put-user-policy` again, then check that a call through the endpoint still
  works (step 4, the journal) and that the check above, from outside, is refused for both models.

Short-term keys last 12 hours at most and are made from AWS credentials, which the instance does not
have. AWS recommends long-term keys for exploration only. The policy above keeps a leaked key to the
one model; the endpoint condition, once verified, also keeps it to calls through the endpoint.

Renew the key before it expires. Make a new one as above, put it in `secrets.env` (step 4), restart,
check the journal, then delete the old one. If you saved the settings on the status page, enter the
new key there instead: Test, then Save and use, with no restart. Then delete the old one:

```
aws iam list-service-specific-credentials --user-name "$NAME-bedrock" --service-name bedrock.amazonaws.com
aws iam delete-service-specific-credential --user-name "$NAME-bedrock" \
  --service-specific-credential-id <old ServiceSpecificCredentialId>
```

An expired or deleted key makes each call fail (`model` events with `"err"`): uncovered commands then
get the answers they get with the fallback off. Nothing else stops.

### 4. The host

In an `ssh` session (Check, above). First the endpoint's name, pinned to its address: the firewall
drops DNS, and La Brea reads `/etc/hosts`. Use your region in the name:

```
echo '10.0.2.20 bedrock-mantle.us-east-1.api.aws' | sudo tee -a /etc/hosts
```

The client still connects by that name, so the TLS check of the service's certificate does not
change. **Verify** after a reboot that the line is still there (cloud-init can write `/etc/hosts`).

Then the firewall: in `/etc/nftables.conf`, in the output chain under `# rules you add`, add

```
    ip daddr 10.0.2.20 tcp dport 443 meta skuid "labrea" accept
```

and load it: `sudo nft -c -f /etc/nftables.conf && sudo systemctl reload nftables`. An upgrade keeps
the edited file.

Then the model settings: on the status page, or in the files.

**On the status page**, through the `ssh` tunnel at `http://localhost:9090/`, in Model fallback:
Provider URL `https://bedrock-mantle.us-east-1.api.aws/v1` (your region), Model
`nvidia.nemotron-nano-3-30b`, API Chat Completions, Auth method Bearer token, the key, and Extra
request fields `{"reasoning_effort":"none"}` (the model's `LABREA_MODEL_BODY` from step 1). Test
must show the model's reply. Then Save and use: the settings apply at once, with no restart.
La Brea keeps them in `/var/lib/labrea/model.json` (mode 0600, the key in clear), so they stay
after a restart and an upgrade, and they win over the model flags. The page never shows the key
again.

**In the files**, instead:

The key: run `sudoedit /etc/labrea/secrets.env` and add the line `LABREA_MODEL_KEY=<the key>`.

The flags: run `sudoedit /etc/labrea/labrea.conf`, add these to `LABREA_FLAGS` (your region and
model):

```
-model-url=https://bedrock-mantle.us-east-1.api.aws/v1 -model-api=chat -model=nvidia.nemotron-nano-3-30b -model-key-header=bearer
```

and the model's `LABREA_MODEL_BODY` line from the table in step 1, on a line of its own. For
Nemotron Nano 3 30B:

```
LABREA_MODEL_BODY='{"reasoning_effort":"none"}'
```

Then `sudo systemctl restart labrea`. An upgrade keeps these flags. Check that the fallback is on:

```
journalctl -u labrea -o cat | grep 'model fallback on'
```

shows `shell model fallback on: nvidia.nemotron-nano-3-30b at
https://bedrock-mantle.us-east-1.api.aws/v1 (chat API, key in Authorization: Bearer)`. For settings
saved on the status page, the line ends with `, as saved on the admin page
(/var/lib/labrea/model.json)` after the next restart, and the flags' line says `model flags not in
use`. The status page's Outbound table shows the Model row with
`(nvidia.nemotron-nano-3-30b, chat API)`, and the Model fallback card in Settings shows `In use:
nvidia.nemotron-nano-3-30b at https://bedrock-mantle.us-east-1.api.aws/v1 (chat API, key in
Authorization: Bearer)`.

Each call logs a `model` event: `journalctl -u labrea -o cat | grep '"event":"model"'`. An answer
the checks accept has `"accepted":true`. `"err"` names a failure, for example:

- `model: HTTP 403: ...`: the key has no access to the model.
- `model: HTTP 400: ...`: the model refuses a request field (step 1, the Verify for the request
  fields).
- A timeout: the firewall rule, a security group rule or the `/etc/hosts` line is missing.
- `model: reply stopped (finish_reason "length")`, with its quotes escaped in the event's JSON: the
  reply was cut at its token limit, because the reasoning or the answer was longer than the limit
  (step 1).
- `model: no text in the reply`: the reply held reasoning only, or nothing.

To turn the fallback off, click Turn off on the status page, or remove the four flags and
`LABREA_MODEL_BODY`, then restart. Settings saved on the status page win over the flags until you
click Forget these settings there (with no model flags, that turns the fallback off). After Turn off, the start log says `shell model fallback off:
turned off on the admin page (/var/lib/labrea/model.json)`.

### 5. Cost

Bedrock bills each call's input and output tokens at its price for the model
(https://aws.amazon.com/bedrock/pricing/). La Brea limits its own use: 40 calls and 80,000 tokens for
each adversary, 200 calls and 400,000 tokens for each address in a UTC day, and 2,000 calls and
4,000,000 tokens for the whole process in a UTC day. The token limits are checked before each call,
so the calls in progress when one is reached can pass it by their own tokens.

With Nemotron Nano 3 30B, a typical call (about 1,000 input tokens and at most 600 output tokens)
costs about $0.0002. The process limit of 4,000,000 tokens a day costs less than $1 a day, even if
all the tokens are output tokens. The interface endpoint bills $0.01 an hour for each Availability
Zone it is in (about $7.30 a month for one zone) and $0.01 for each GB it carries
(https://aws.amazon.com/privatelink/pricing/), used or not: delete it when the fallback is off.

To delete the endpoint, with the variables of step 2 set, delete it and wait until its network
interface is gone:

```
vpce=$(aws ec2 describe-vpc-endpoints --region "$AWS_REGION" --output text --filters "$f" \
  "Name=service-name,Values=com.amazonaws.$AWS_REGION.bedrock-mantle" --query 'VpcEndpoints[0].VpcEndpointId')
aws ec2 delete-vpc-endpoints --region "$AWS_REGION" --vpc-endpoint-ids "$vpce"
aws ec2 describe-network-interfaces --region "$AWS_REGION" --output text \
  --filters "Name=vpc-id,Values=$vpc" "Name=addresses.private-ip-address,Values=10.0.2.20" \
  --query 'length(NetworkInterfaces)'      # again until it says 0
```

Do this before `deploy/ec2.sh down` too: `down` does not wait for that interface, and it cannot
delete the `<NAME>-bedrock` group while the interface is there. With the interface gone, `down`
deletes the group with the rest. To keep the deployment, delete the group yourself:

```
sg_br=$(aws ec2 describe-security-groups --region "$AWS_REGION" --output text --filters "$f" \
  "Name=group-name,Values=$NAME-bedrock" --query 'SecurityGroups[0].GroupId')
aws ec2 revoke-security-group-egress --region "$AWS_REGION" --group-id "$sg_admin" \
  --ip-permissions "IpProtocol=tcp,FromPort=443,ToPort=443,UserIdGroupPairs=[{GroupId=$sg_br}]"
aws ec2 delete-security-group --region "$AWS_REGION" --group-id "$sg_br"
```

`down` does not touch IAM: delete the key's user yourself:

```
aws iam delete-service-specific-credential --user-name "$NAME-bedrock" --service-specific-credential-id <id>
aws iam delete-user-policy --user-name "$NAME-bedrock" --policy-name bedrock-inference
aws iam delete-user --user-name "$NAME-bedrock"
```

## DNS

To publish the company's domain and the AD zone delegation, follow aws.md, DNS. `up` prints the
command that writes the records for the Elastic IP.

UDP 53 has a global reply limit (README, DNS for a real domain). During a flood, the `dns_query`
count on the status page covers only the replies sent in full; `dns_limit` sums the rest once a
minute. No flag or conf change is needed.

## Delete

```
deploy/ec2.sh down
```

`down` asks you to type `NAME`. It then releases the Elastic IP, terminates the instance and deletes
the endpoint, network interfaces, S3 gateway endpoint, security groups, subnets, route tables,
internet gateway and VPC. With `S3_BUCKET` set, it also deletes `labrea-deploy/<NAME>/` in the bucket.
The instance's disk, and the deployment's seed in it, are deleted with the instance.
