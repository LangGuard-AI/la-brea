#!/usr/bin/env bash
# Deploy the La Brea feed receiver for AWS WAF with the AWS CLI (v2).
#
#   ./deploy.sh [--stack NAME] [--region REGION] [Parameter=Value ...]
#
# Example: ./deploy.sh --region us-east-1 WafScope=CLOUDFRONT RuleAction=COUNT
# Parameters: NamePrefix WafScope RuleAction BlockWhich MinConfidence AllowList MaxAddresses
# AlarmTopicArn (see template.yaml). Run it again with other values to change them.
set -euo pipefail

usage() {
  sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
  echo "deploy.sh: $*" >&2
  exit 1
}

stack=labrea-waf
region=""
params=()
while [ $# -gt 0 ]; do
  case "$1" in
    --stack) [ $# -ge 2 ] || die "--stack needs a name"; stack=$2; shift 2 ;;
    --region) [ $# -ge 2 ] || die "--region needs a region"; region=$2; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *=*) params+=("$1"); shift ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

command -v aws >/dev/null || die "the AWS CLI v2 is not installed: https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html"
region=${region:-${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}}
[ -n "$region" ] || die "no region: use --region"

prefix=labrea
scope=REGIONAL
allow=""
for p in ${params[@]+"${params[@]}"}; do
  case "$p" in
    NamePrefix=*) prefix=${p#NamePrefix=} ;;
    WafScope=*) scope=${p#WafScope=} ;;
    AllowList=*) allow=${p#AllowList=} ;;
  esac
done
if [ "$scope" = CLOUDFRONT ] && [ "$region" != us-east-1 ]; then
  die "WafScope=CLOUDFRONT must be deployed in us-east-1 (use --region us-east-1)"
fi
# The receiver refuses every push when AllowList holds an entry it cannot read: check it here.
if [ -n "$allow" ] && command -v python3 >/dev/null; then
  python3 -c 'import ipaddress, sys
for p in sys.argv[1].split(","):
    if p.strip():
        ipaddress.ip_network(p.strip(), strict=False)' "$allow" 2>/dev/null ||
    die "AllowList=$allow: give addresses or CIDRs, with commas between them"
fi

here=$(cd "$(dirname "$0")" && pwd)
account=$(aws sts get-caller-identity --query Account --output text)
bucket="$prefix-artifacts-$account-$region"

# A private bucket for the packaged function code.
if ! aws s3api head-bucket --bucket "$bucket" --expected-bucket-owner "$account" --region "$region" >/dev/null 2>&1; then
  echo "Creating the artifacts bucket s3://$bucket"
  if [ "$region" = us-east-1 ]; then
    aws s3api create-bucket --bucket "$bucket" --region "$region" >/dev/null
  else
    aws s3api create-bucket --bucket "$bucket" --region "$region" \
      --create-bucket-configuration "LocationConstraint=$region" >/dev/null
  fi
  aws s3api wait bucket-exists --bucket "$bucket" --region "$region"
  aws s3api put-public-access-block --bucket "$bucket" --region "$region" \
    --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  aws s3api put-bucket-ownership-controls --bucket "$bucket" --region "$region" \
    --ownership-controls 'Rules=[{ObjectOwnership=BucketOwnerEnforced}]'
  aws s3api put-bucket-encryption --bucket "$bucket" --region "$region" \
    --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
  aws s3api put-bucket-policy --bucket "$bucket" --region "$region" --policy "{
    \"Version\": \"2012-10-17\",
    \"Statement\": [{\"Sid\": \"TLSOnly\", \"Effect\": \"Deny\", \"Principal\": \"*\", \"Action\": \"s3:*\",
      \"Resource\": [\"arn:aws:s3:::$bucket\", \"arn:aws:s3:::$bucket/*\"],
      \"Condition\": {\"Bool\": {\"aws:SecureTransport\": \"false\"}}}]
  }"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

aws cloudformation package --region "$region" \
  --template-file "$here/template.yaml" \
  --s3-bucket "$bucket" --s3-prefix "$stack" \
  --output-template-file "$work/packaged.yaml" >/dev/null

overrides=()
if [ ${#params[@]} -gt 0 ]; then
  overrides=(--parameter-overrides "${params[@]}")
fi
aws cloudformation deploy --region "$region" \
  --stack-name "$stack" \
  --template-file "$work/packaged.yaml" \
  --capabilities CAPABILITY_IAM CAPABILITY_AUTO_EXPAND \
  --no-fail-on-empty-changeset \
  ${overrides[@]+"${overrides[@]}"}

output() {
  aws cloudformation describe-stacks --region "$region" --stack-name "$stack" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}

aws cloudformation describe-stacks --region "$region" --stack-name "$stack" \
  --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' --output table

# The command to change this stack later: the same region and stack (another one makes a second
# stack), and the same NamePrefix, so that the same artifacts bucket is used.
again="$0 --stack $stack --region $region"
if [ "$prefix" != labrea ]; then
  again="$again NamePrefix=$prefix"
fi

cat <<EOF

Next steps:
  1. Read the token:
       $(output TokenCommand)
  2. On La Brea, set the token in LABREA_FEED_PUSH_TOKEN and start it with
       -feed-push-url $(output CollectionUrl)
     La Brea must reach that URL over HTTPS (port 443).
  3. Add the rule group to your web ACL (in the same scope and region):
       $(output RuleGroupArn)
     The stack starts with RuleAction=COUNT. To block when the counts look right, or to change
     another value, run this script again with the same region and stack:
       $again RuleAction=BLOCK
  Guide: https://labrea.langguard.ai/aws-waf/
EOF
