#!/bin/sh
# Provisions La Brea on AWS EC2 with the AWS CLI, in the layout of deploy/aws.md, in a new VPC of its
# own. Run from a checkout of this repository: it builds the package (deploy/package.sh), and the
# instance installs it at first boot with install.sh, every plug-in on. Runbook: deploy/ec2.md.
#
#   deploy/ec2.sh up      create the VPC, network, instance and Elastic IP, then install La Brea
#   deploy/ec2.sh ssh     SSH to the management interface, with the status page on localhost:9090
#   deploy/ec2.sh down    delete everything "up" created (asks first)
#
# Required: AWS_REGION, S3_BUCKET (an existing bucket in AWS_REGION, for the package at first boot),
#   KEY_NAME (an existing EC2 key pair), and for "ssh" KEY_FILE (its private key).
# Optional: NAME (default labrea; tags every resource and tells deployments apart),
#   INSTANCE_TYPE (default t4g.small), AZ (default the first zone that offers INSTANCE_TYPE),
#   LABREA_SSH=1, LABREA_DOMAIN_TLD, LABREA_DNS_ZONE, LABREA_FLOOR (the reply floor, a Go duration
#   such as 1s; default 750ms), LABREA_SENSOR (the sensor's name in events and the feed: letters,
#   digits, ., _ and -) (passed to install.sh), ASN_DB (an IP-to-ASN table you downloaded,
#   ip2asn-combined.tsv.gz: package.sh puts it in the package and install.sh gives labrea -asn-db),
#   LABREA_SEEP_ADDRS (the seep sites' egress IPv4 addresses, comma separated: one security group rule
#   each on tcp 9443, the private seep listener, and LABREA_SEEP=1 for install.sh; aws.md, Seep sites).
# Needs AWS CLI v2 (ec2-instance-connect open-tunnel), and go and git to build the package.
set -eu
case ${ASN_DB:-} in "" | /*) ;; *) export ASN_DB="$PWD/$ASN_DB" ;; esac # package.sh runs after the cd
cd "$(dirname "$0")/.."
export AWS_PAGER=""

die() { echo "error: $*" >&2; exit 1; }
log() { echo "== $*" >&2; }
[ -n "${AWS_REGION:-}" ] || die "set AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
NAME=${NAME:-labrea}
case $NAME in *[!a-z0-9-]* | "") die "NAME: lower-case letters, digits and - only" ;; esac
INSTANCE_TYPE=${INSTANCE_TYPE:-t4g.small}
TAG=labrea-deploy
VPC_CIDR=10.0.0.0/16
PUB_CIDR=10.0.1.0/24
ADM_CIDR=10.0.2.0/24
TARPIT_IP=10.0.1.10
ADMIN_IP=10.0.2.10
PREFIX=labrea-deploy/$NAME

a() { aws --output text "$@"; }
# --tag-specifications value for a new resource of type $1
tags() { echo "ResourceType=$1,Tags=[{Key=Name,Value=$NAME-${2:-$1}},{Key=$TAG,Value=$NAME}]"; }
vpc_id() {
	v=$(a ec2 describe-vpcs --filters "Name=tag:$TAG,Values=$NAME" --query 'Vpcs[].VpcId')
	[ "$(echo "$v" | wc -w)" -le 1 ] || die "more than one VPC tagged $TAG=$NAME: $v"
	echo "$v"
}
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
# first_boot_off removes what only first boot needs, whether "up" got through or failed: the S3
# egress rule on the tarpit's security group, the package in S3, and the user data file.
first_boot_off() {
	[ -z "${ud:-}" ] || rm -f "$ud"
	if [ -n "${s3rule:-}" ]; then
		a ec2 revoke-security-group-egress --group-id "$sg_tarpit" --security-group-rule-ids "$s3rule" >/dev/null ||
			echo "warning: could not remove egress rule $s3rule from $sg_tarpit; run deploy/ec2.sh down" >&2
		s3rule=
	fi
	if [ -n "${s3obj:-}" ]; then
		a s3 rm "$s3obj" >/dev/null || echo "warning: could not delete $s3obj" >&2
		s3obj=
	fi
}
eice_id() {
	# shellcheck disable=SC2016 # JMESPath literal, not a shell expansion
	a ec2 describe-instance-connect-endpoints --filters "Name=vpc-id,Values=$1" \
		--query 'InstanceConnectEndpoints[?State==`create-complete`].InstanceConnectEndpointId | [0]'
}

up() {
	[ -n "${S3_BUCKET:-}" ] || die "set S3_BUCKET"
	[ -n "${KEY_NAME:-}" ] || die "set KEY_NAME"
	for v in "${LABREA_DOMAIN_TLD:-}" "${LABREA_DNS_ZONE:-}"; do
		case $v in *[!a-z0-9.-]*) die "LABREA_DOMAIN_TLD and LABREA_DNS_ZONE: lower-case letters, digits, . and - only" ;; esac
	done
	case ${LABREA_SEEP_ADDRS:-} in *[!0-9.,]*) die "LABREA_SEEP_ADDRS: IPv4 addresses, comma separated" ;; esac
	if [ -n "${LABREA_FLOOR:-}" ]; then # labrea's own flag parser checks it, and exits at -h
		case $LABREA_FLOOR in *[!0-9.a-z]*) die "LABREA_FLOOR=$LABREA_FLOOR: a Go duration such as 750ms or 1s" ;; esac
		err=$(go run ./cmd/labrea -floor="$LABREA_FLOOR" -h 2>&1 >/dev/null) ||
			die "LABREA_FLOOR: $(printf '%s\n' "$err" | head -n 1)"
	fi
	if [ -n "${LABREA_SENSOR:-}" ]; then # as install.sh checks it: the user data and labrea.conf split on spaces
		case $LABREA_SENSOR in *[!A-Za-z0-9._-]*) die "LABREA_SENSOR=$LABREA_SENSOR: letters, digits, ., _ and - only" ;; esac
		err=$(go run ./cmd/labrea -sensor="$LABREA_SENSOR" -h 2>&1 >/dev/null) ||
			die "LABREA_SENSOR: $(printf '%s\n' "$err" | head -n 1)"
	fi
	if [ -n "${ASN_DB:-}" ]; then
		. deploy/asn.sh
		asn_check "$ASN_DB" || exit 1 # it says why
	fi
	[ -z "$(vpc_id)" ] || die "a deployment named $NAME exists: deploy/ec2.sh down, or set another NAME"
	a ec2 describe-key-pairs --key-names "$KEY_NAME" >/dev/null || die "no key pair $KEY_NAME in $AWS_REGION"
	loc=$(a s3api get-bucket-location --bucket "$S3_BUCKET") || die "cannot read bucket $S3_BUCKET"
	[ "$loc" = None ] && loc=us-east-1
	[ "$loc" = "$AWS_REGION" ] || die "bucket $S3_BUCKET is in $loc, not $AWS_REGION"

	case $(a ec2 describe-instance-types --instance-types "$INSTANCE_TYPE" \
		--query 'InstanceTypes[0].ProcessorInfo.SupportedArchitectures') in
	*arm64*) arch=arm64 ;;
	*x86_64*) arch=amd64 ;;
	*) die "unknown architecture for $INSTANCE_TYPE" ;;
	esac
	az=${AZ:-$(a ec2 describe-instance-type-offerings --location-type availability-zone \
		--filters "Name=instance-type,Values=$INSTANCE_TYPE" --query 'sort_by(InstanceTypeOfferings,&Location)[0].Location')}
	[ -n "$az" ] && [ "$az" != None ] || die "$INSTANCE_TYPE is not offered in $AWS_REGION"
	ami=$(a ssm get-parameter --name "/aws/service/canonical/ubuntu/server/24.04/stable/current/$arch/hvm/ebs-gp3/ami-id" \
		--query Parameter.Value)

	partition=$(a sts get-caller-identity --query Arn | cut -d: -f2)
	log "building the $arch package"
	pkg=$(ARCHES=$arch deploy/package.sh | tail -n 1)
	sum=$(sha256 "$pkg")
	key=$PREFIX/$(basename "$pkg")
	s3rule="" s3obj="" ud=""
	trap first_boot_off EXIT
	trap 'exit 130' INT TERM
	a s3 cp "$pkg" "s3://$S3_BUCKET/$key" >/dev/null
	s3obj="s3://$S3_BUCKET/$key"
	# regional endpoint: the instance reaches S3 only through the VPC's gateway endpoint
	url=$(a s3 presign "s3://$S3_BUCKET/$key" --expires-in 3600 --endpoint-url "https://s3.$AWS_REGION.amazonaws.com")

	log "network in $az (anything made before a failure is removed by: deploy/ec2.sh down)"
	vpc=$(a ec2 create-vpc --cidr-block $VPC_CIDR --tag-specifications "$(tags vpc)" --query Vpc.VpcId)
	a ec2 wait vpc-available --vpc-ids "$vpc"
	igw=$(a ec2 create-internet-gateway --tag-specifications "$(tags internet-gateway igw)" --query InternetGateway.InternetGatewayId)
	a ec2 attach-internet-gateway --internet-gateway-id "$igw" --vpc-id "$vpc"
	pub=$(a ec2 create-subnet --vpc-id "$vpc" --cidr-block $PUB_CIDR --availability-zone "$az" \
		--tag-specifications "$(tags subnet tarpit)" --query Subnet.SubnetId)
	adm=$(a ec2 create-subnet --vpc-id "$vpc" --cidr-block $ADM_CIDR --availability-zone "$az" \
		--tag-specifications "$(tags subnet admin)" --query Subnet.SubnetId)
	rt_pub=$(a ec2 create-route-table --vpc-id "$vpc" --tag-specifications "$(tags route-table tarpit)" --query RouteTable.RouteTableId)
	a ec2 create-route --route-table-id "$rt_pub" --destination-cidr-block 0.0.0.0/0 --gateway-id "$igw" >/dev/null
	a ec2 associate-route-table --route-table-id "$rt_pub" --subnet-id "$pub" >/dev/null
	rt_adm=$(a ec2 create-route-table --vpc-id "$vpc" --tag-specifications "$(tags route-table admin)" --query RouteTable.RouteTableId)
	a ec2 associate-route-table --route-table-id "$rt_adm" --subnet-id "$adm" >/dev/null # local routes only
	# the endpoint lets the instance read the package and nothing else in S3
	a ec2 create-vpc-endpoint --vpc-id "$vpc" --vpc-endpoint-type Gateway --service-name "com.amazonaws.$AWS_REGION.s3" \
		--route-table-ids "$rt_pub" --tag-specifications "$(tags vpc-endpoint s3)" \
		--policy-document "{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:$partition:s3:::$S3_BUCKET/$key\"}]}" >/dev/null
	s3pl=$(a ec2 describe-managed-prefix-lists --filters "Name=prefix-list-name,Values=com.amazonaws.$AWS_REGION.s3" \
		--query 'PrefixLists[0].PrefixListId')

	log "security groups (no outbound rules)"
	sg() {
		g=$(a ec2 create-security-group --vpc-id "$vpc" --group-name "$NAME-$1" --description "$2" \
			--tag-specifications "$(tags security-group "$1")" --query GroupId)
		a ec2 revoke-security-group-egress --group-id "$g" --ip-permissions 'IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0}]' >/dev/null
		echo "$g"
	}
	sg_tarpit=$(sg tarpit "La Brea tarpit ports from anywhere")
	sg_admin=$(sg admin "La Brea management interface: SSH from the Instance Connect Endpoint")
	sg_eice=$(sg eice "EC2 Instance Connect Endpoint: SSH to the management interface")
	perms=""
	# the whole public pool (install.sh, labrea -public-plan): the seed chooses which of these the
	# instance serves; the host drops the others on the tarpit address, so they look filtered as every
	# port this group does not open. tcp 22 only with LABREA_SSH=1, after the install (below)
	for p in tcp:80 tcp:3389 tcp:53 udp:53 tcp:443 tcp:3000 tcp:5173 tcp:8080; do
		perms="$perms {\"IpProtocol\":\"${p%:*}\",\"FromPort\":${p#*:},\"ToPort\":${p#*:},\"IpRanges\":[{\"CidrIp\":\"0.0.0.0/0\"}]}"
	done
	# the seep listener: private, open only to each seep site's egress address
	for sa in $(echo "${LABREA_SEEP_ADDRS:-}" | tr ',' ' '); do
		perms="$perms {\"IpProtocol\":\"tcp\",\"FromPort\":9443,\"ToPort\":9443,\"IpRanges\":[{\"CidrIp\":\"$sa/32\"}]}"
	done
	a ec2 authorize-security-group-ingress --group-id "$sg_tarpit" --ip-permissions "[$(echo "$perms" | sed 's/^ //; s/} {/},{/g')]" >/dev/null
	# first boot only: the package download through the S3 gateway endpoint; removed once La Brea answers
	s3rule=$(a ec2 authorize-security-group-egress --group-id "$sg_tarpit" \
		--ip-permissions "IpProtocol=tcp,FromPort=443,ToPort=443,PrefixListIds=[{PrefixListId=$s3pl}]" \
		--query 'SecurityGroupRules[0].SecurityGroupRuleId')
	a ec2 authorize-security-group-ingress --group-id "$sg_admin" \
		--ip-permissions "IpProtocol=tcp,FromPort=22,ToPort=22,UserIdGroupPairs=[{GroupId=$sg_eice}]" >/dev/null
	a ec2 authorize-security-group-egress --group-id "$sg_eice" \
		--ip-permissions "IpProtocol=tcp,FromPort=22,ToPort=22,UserIdGroupPairs=[{GroupId=$sg_admin}]" >/dev/null
	eice=$(a ec2 create-instance-connect-endpoint --subnet-id "$adm" --security-group-ids "$sg_eice" \
		--tag-specifications "$(tags instance-connect-endpoint eice)" --query InstanceConnectEndpoint.InstanceConnectEndpointId)

	log "network interfaces and Elastic IP"
	eni_t=$(a ec2 create-network-interface --subnet-id "$pub" --private-ip-address $TARPIT_IP --groups "$sg_tarpit" \
		--tag-specifications "$(tags network-interface tarpit)" --query NetworkInterface.NetworkInterfaceId)
	eni_a=$(a ec2 create-network-interface --subnet-id "$adm" --private-ip-address $ADMIN_IP --groups "$sg_admin" \
		--tag-specifications "$(tags network-interface admin)" --query NetworkInterface.NetworkInterfaceId)
	addr=$(a ec2 allocate-address --domain vpc --tag-specifications "$(tags elastic-ip eip)" --query '[AllocationId,PublicIp]')
	alloc=$(echo "$addr" | cut -f1) eip=$(echo "$addr" | cut -f2)

	ud=$(mktemp)
	env="LABREA_PUBLIC_IP=$TARPIT_IP LABREA_ADMIN_IP=$ADMIN_IP LABREA_DNS_ADDR=$eip"
	[ "${LABREA_SSH:-}" = 1 ] && env="$env LABREA_SSH=1"
	[ -n "${LABREA_DOMAIN_TLD:-}" ] && env="$env LABREA_DOMAIN_TLD=$LABREA_DOMAIN_TLD"
	[ -n "${LABREA_DNS_ZONE:-}" ] && env="$env LABREA_DNS_ZONE=$LABREA_DNS_ZONE"
	[ -n "${LABREA_FLOOR:-}" ] && env="$env LABREA_FLOOR=$LABREA_FLOOR"
	[ -n "${LABREA_SENSOR:-}" ] && env="$env LABREA_SENSOR=$LABREA_SENSOR"
	[ -n "${LABREA_SEEP_ADDRS:-}" ] && env="$env LABREA_SEEP=1"
	cat >"$ud" <<EOF
#!/bin/sh
set -eu
cd /root
curl -fsS --retry 5 -o labrea.tar.gz '$url'
echo '$sum  labrea.tar.gz' | sha256sum -c -
tar -xzf labrea.tar.gz
$env labrea-*/install.sh
EOF

	log "instance ($INSTANCE_TYPE, Ubuntu 24.04 $arch, no IAM role, IMDSv2 hop limit 1)"
	inst=$(a ec2 run-instances --image-id "$ami" --instance-type "$INSTANCE_TYPE" --key-name "$KEY_NAME" \
		--network-interfaces "DeviceIndex=0,NetworkInterfaceId=$eni_t" "DeviceIndex=1,NetworkInterfaceId=$eni_a" \
		--metadata-options HttpTokens=required,HttpPutResponseHopLimit=1,HttpEndpoint=enabled \
		--user-data "file://$ud" --tag-specifications "$(tags instance)" "$(tags volume)" \
		--query 'Instances[0].InstanceId')
	a ec2 wait instance-running --instance-ids "$inst"
	a ec2 associate-address --allocation-id "$alloc" --network-interface-id "$eni_t" --private-ip-address $TARPIT_IP >/dev/null

	log "waiting for La Brea on http://$eip/ (first boot and install, up to 15 minutes)"
	i=0
	until [ "$(curl -s -o /dev/null --connect-timeout 5 -m 10 -w '%{time_connect}' "http://$eip/" || true)" != 0.000000 ]; do
		i=$((i + 1))
		[ $i -lt 90 ] || die "no answer on port 80; boot log: aws ec2 get-console-output --instance-id $inst --latest --output text"
		sleep 10
	done
	first_boot_off
	if [ "${LABREA_SSH:-}" = 1 ]; then
		# only now: until install.sh moved the host's own sshd to the management interface, port 22
		# on the public address was the real sshd
		a ec2 authorize-security-group-ingress --group-id "$sg_tarpit" \
			--ip-permissions 'IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0}]' >/dev/null
	fi

	log "waiting for the Instance Connect Endpoint"
	i=0
	until [ "$(a ec2 describe-instance-connect-endpoints --instance-connect-endpoint-ids "$eice" \
		--query 'InstanceConnectEndpoints[0].State')" = create-complete ]; do
		i=$((i + 1))
		[ $i -lt 60 ] || die "endpoint $eice not ready after 10 minutes"
		sleep 10
	done

	cat <<EOF
La Brea is up.
  public address: $eip (tarpit interface $TARPIT_IP; management interface $ADMIN_IP, no public address)
  instance:       $inst ($az)
  SSH, and the status page on http://127.0.0.1:9090/:  KEY_FILE=<private key> deploy/ec2.sh ssh
  on the instance:
    admin token:  sudo grep ADMIN_TOKEN /etc/labrea/secrets.env
    telemetry:    journalctl -u labrea -o cat -f
    public ports: journalctl -u labrea -o cat | grep 'public services'   (the seed's plan: ec2.md, Ports)
    DNS records:  sudo sh -c '. /etc/labrea/labrea.conf; cd /opt/labrea && runuser -u labrea -- bin/labrea \$LABREA_FLAGS -dns-records -public-ip $eip'
EOF
}

ssh_() {
	[ -n "${KEY_FILE:-}" ] || die "set KEY_FILE to the private key of KEY_NAME"
	vpc=$(vpc_id)
	[ -n "$vpc" ] || die "no deployment named $NAME in $AWS_REGION"
	e=$(eice_id "$vpc")
	[ -n "$e" ] && [ "$e" != None ] || die "no ready Instance Connect Endpoint in $vpc"
	exec ssh -i "$KEY_FILE" -o HostKeyAlias="$NAME-admin" -L "9090:$ADMIN_IP:9090" \
		-o ProxyCommand="aws ec2-instance-connect open-tunnel --instance-connect-endpoint-id $e --private-ip-address $ADMIN_IP" \
		"$@" "ubuntu@$ADMIN_IP"
}

down() {
	vpc=$(vpc_id)
	eips=$(a ec2 describe-addresses --filters "Name=tag:$TAG,Values=$NAME" --query 'Addresses[].AllocationId')
	[ -n "$vpc$eips" ] || die "nothing tagged $TAG=$NAME in $AWS_REGION"
	printf 'Delete deployment %s in %s (VPC %s, its instance and Elastic IP)? Type its name: ' "$NAME" "$AWS_REGION" "${vpc:-none}"
	read -r answer
	[ "$answer" = "$NAME" ] || die "not deleted"
	for al in $eips; do
		as=$(a ec2 describe-addresses --allocation-ids "$al" --query 'Addresses[0].AssociationId')
		[ "$as" = None ] || a ec2 disassociate-address --association-id "$as"
		a ec2 release-address --allocation-id "$al"
	done
	if [ -n "$vpc" ]; then
		f="Name=vpc-id,Values=$vpc"
		insts=$(a ec2 describe-instances --filters "$f" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
			--query 'Reservations[].Instances[].InstanceId')
		if [ -n "$insts" ]; then
			# shellcheck disable=SC2086
			a ec2 terminate-instances --instance-ids $insts >/dev/null
			# shellcheck disable=SC2086
			a ec2 wait instance-terminated --instance-ids $insts
		fi
		for e in $(a ec2 describe-instance-connect-endpoints --filters "$f" --query 'InstanceConnectEndpoints[].InstanceConnectEndpointId'); do
			a ec2 delete-instance-connect-endpoint --instance-connect-endpoint-id "$e" >/dev/null
			i=0
			while [ "$(a ec2 describe-instance-connect-endpoints --filters "$f" \
				--query "InstanceConnectEndpoints[?InstanceConnectEndpointId=='$e' && State!='delete-complete'] | length(@)")" != 0 ]; do
				i=$((i + 1))
				[ $i -lt 60 ] || die "endpoint $e not deleted after 10 minutes; run down again"
				sleep 10
			done
		done
		for n in $(a ec2 describe-network-interfaces --filters "$f" --query 'NetworkInterfaces[?!RequesterManaged].NetworkInterfaceId'); do
			a ec2 delete-network-interface --network-interface-id "$n"
		done
		for e in $(a ec2 describe-vpc-endpoints --filters "$f" --query 'VpcEndpoints[].VpcEndpointId'); do
			a ec2 delete-vpc-endpoints --vpc-endpoint-ids "$e" >/dev/null
		done
		sgs=$(a ec2 describe-security-groups --filters "$f" --query "SecurityGroups[?GroupName!='default'].GroupId")
		for g in $sgs; do # the groups refer to each other: remove the rules first
			in=$(a ec2 describe-security-group-rules --filters "Name=group-id,Values=$g" --query 'SecurityGroupRules[?!IsEgress].SecurityGroupRuleId')
			out=$(a ec2 describe-security-group-rules --filters "Name=group-id,Values=$g" --query 'SecurityGroupRules[?IsEgress].SecurityGroupRuleId')
			# shellcheck disable=SC2086
			[ -z "$in" ] || a ec2 revoke-security-group-ingress --group-id "$g" --security-group-rule-ids $in >/dev/null
			# shellcheck disable=SC2086
			[ -z "$out" ] || a ec2 revoke-security-group-egress --group-id "$g" --security-group-rule-ids $out >/dev/null
		done
		for g in $sgs; do a ec2 delete-security-group --group-id "$g"; done
		for s in $(a ec2 describe-subnets --filters "$f" --query 'Subnets[].SubnetId'); do
			a ec2 delete-subnet --subnet-id "$s"
		done
		for r in $(a ec2 describe-route-tables --filters "$f" --query 'RouteTables[?!(Associations[?Main])].RouteTableId'); do
			a ec2 delete-route-table --route-table-id "$r"
		done
		for g in $(a ec2 describe-internet-gateways --filters "Name=attachment.vpc-id,Values=$vpc" --query 'InternetGateways[].InternetGatewayId'); do
			a ec2 detach-internet-gateway --internet-gateway-id "$g" --vpc-id "$vpc"
			a ec2 delete-internet-gateway --internet-gateway-id "$g"
		done
		a ec2 delete-vpc --vpc-id "$vpc"
	fi
	[ -z "${S3_BUCKET:-}" ] || a s3 rm "s3://$S3_BUCKET/$PREFIX/" --recursive >/dev/null
	echo "deleted $NAME"
}

case ${1:-} in
up) up ;;
ssh) shift && ssh_ "$@" ;;
down) down ;;
*) die "usage: deploy/ec2.sh up | ssh [ssh options] | down" ;;
esac
