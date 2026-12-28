# Deploy La Brea on EC2 with deploy/ec2.sh

`deploy/ec2.sh` creates the layout in [aws.md](aws.md) with the AWS CLI, in a new Virtual Private
Cloud (VPC) of its own. The instance installs La Brea at first boot with the package from
`deploy/package.sh` and `install.sh`.

## Isolation

La Brea is a deception server that attackers are invited to probe.

- Run it in its own AWS account. Keep that account away from LangGuard systems: no VPC peering, no
  Transit Gateway, no VPN into LangGuard networks, and no credentials or IAM roles that reach them.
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

To change the floor on a running instance, edit `-floor` in `LABREA_FLAGS` in
`/etc/labrea/labrea.conf` (add `-floor=1s` if it is not there), then run
`sudo systemctl restart labrea`. Or run a newer package's `install.sh` with `LABREA_FLOOR=<value>`:
it adds or replaces `-floor` and keeps the other flags. Check the floor in use in the start log:
`journalctl -u labrea -o cat | grep 'with jitter'` shows, for example,
`floor 750ms (to 937.5ms with jitter)`. The status page shows it as "Reply floor".

The script sets no API keys or tokens. `install.sh` writes a new `LABREA_ADMIN_TOKEN` and
`LABREA_LURE_KEY` to `/etc/labrea/secrets.env` on the instance (root only). Add other keys there
(`LABREA_MODEL_KEY`, `LABREA_EXPORT_TOKEN`, `LABREA_FEED_TOKEN`), then run
`sudo systemctl restart labrea`. A model gateway, collector or webhook also needs an outbound rule in
the security group and in `nftables.conf` (README, Deploy).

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
| TCP 443 | vCenter web client, TLS (`-plugin-listen vcenter=`, vcenter-vmdir) | about 50% |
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

The instance's own TCP/IP stack is Linux's, with TTL 64. The site and RDP pose as the Windows web
server and DNS as the Windows DC, so the same file also has an output chain (type filter, hook
output, priority mangle) that sets `ip ttl` (on IPv6 `ip6 hoplimit`) to 128, Windows' value, on the
replies from those ports on the tarpit address, tcp and udp. SSH, vCenter, the rules API and Vite
pose as Linux hosts and keep 64. The ports come from `labrea -public-ports` (`windows-tcp=`,
`windows-udp=`), which reads each listener's host in the persona, so flags you pin by hand get the
same treatment. The chain changes only the TTL and accepts every packet: the egress rules stay as
they are. TTL alone does not pass p0f or `nmap -O`: the window size, MSS, TCP option order and
timestamps still show Linux (IMPROVEMENTS.md).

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
