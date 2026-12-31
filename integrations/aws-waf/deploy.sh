#!/usr/bin/env bash
# Deploy the La Brea feed receiver for AWS WAF with the AWS CLI (v2).
#
#   ./deploy.sh --region REGION [--stack NAME] [--cloudfront | --no-cloudfront] [Parameter=Value ...]
#
# The main stack NAME (template.yaml, default labrea-waf) holds the receiver and, unless
# Regional=false, a regional blocking target in REGION. --cloudfront adds a CloudFront target: the
# stack NAME-cloudfront (target.yaml) in us-east-1. Without a flag, an existing NAME-cloudfront is
# updated too. --no-cloudfront deletes it. The CloudFront target belongs to one main stack (its tag
# labrea:receiver=REGION/NAME): the script stops when it belongs to another one.
#
# Main stack: NamePrefix RuleAction BlockWhich MinConfidence AllowList MaxAddresses AlarmTopicArn
# NoRequestMinutes Regional WebAclArn CreateWebAcl RulePriority ExtraIPSetArns. CloudFront target:
# CloudFrontWebAclArn CloudFrontCreateWebAcl CloudFrontRulePriority. NamePrefix and RuleAction go
# to both stacks. A value you do not give stays as it is (a new CloudFront target gets the
# NamePrefix of the main stack). Run the script again to change one.
#
# Examples:
#   ./deploy.sh --region eu-west-1
#   ./deploy.sh --region eu-west-1 WebAclArn=arn:aws:wafv2:eu-west-1:111122223333:regional/webacl/site/1a2b
#   ./deploy.sh --region eu-west-1 --cloudfront CloudFrontCreateWebAcl=true
#   ./deploy.sh --region eu-west-1 RuleAction=BLOCK
#   ./deploy.sh --region eu-west-1 --no-cloudfront
# Guide: https://labrea.langguard.ai/auto-blocking/aws-waf/
set -euo pipefail

GUIDE=https://labrea.langguard.ai/auto-blocking/aws-waf/
CF_REGION=us-east-1 # AWS WAF keeps every resource of the CloudFront scope in us-east-1
OWNER_TAG=labrea:receiver # tag of the CloudFront target stack: REGION/NAME of the main stack that writes it

usage() {
  sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
  echo "deploy.sh: $*" >&2
  exit 1
}

stack=labrea-waf
region=""
cloudfront="" # on, off, or empty: update the CloudFront target if it exists
main_params=()
cf_params=()
cf_given=""
user_extra=""
extra_given=""
prefix=labrea
prefix_given=""
allow=""
while [ $# -gt 0 ]; do
  case "$1" in
    --stack) [ $# -ge 2 ] || die "--stack needs a name"; stack=$2; shift 2 ;;
    --region) [ $# -ge 2 ] || die "--region needs a region"; region=$2; shift 2 ;;
    --cloudfront)
      [ "$cloudfront" != off ] || die "give --cloudfront or --no-cloudfront, not both"
      cloudfront=on; shift ;;
    --no-cloudfront)
      [ "$cloudfront" != on ] || die "give --cloudfront or --no-cloudfront, not both"
      cloudfront=off; shift ;;
    -h | --help) usage; exit 0 ;;
    WafScope=*)
      die "WafScope is gone. The main stack makes a regional target in its own region. For CloudFront, add --cloudfront: it makes a target stack in us-east-1. Guide: $GUIDE" ;;
    CloudFrontWebAclArn=*) cf_params+=("WebAclArn=${1#*=}"); cf_given=1; shift ;;
    CloudFrontCreateWebAcl=*) cf_params+=("CreateWebAcl=${1#*=}"); cf_given=1; shift ;;
    CloudFrontRulePriority=*) cf_params+=("RulePriority=${1#*=}"); cf_given=1; shift ;;
    NamePrefix=* | RuleAction=*)
      main_params+=("$1"); cf_params+=("$1")
      case "$1" in NamePrefix=*) prefix=${1#NamePrefix=}; prefix_given=1 ;; esac
      shift ;;
    ExtraIPSetArns=*) user_extra=${1#*=}; extra_given=1; shift ;;
    AllowList=*) allow=${1#AllowList=}; main_params+=("$1"); shift ;;
    *=*) main_params+=("$1"); shift ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

if [ -n "$cf_given" ] && [ "$cloudfront" = off ]; then
  die "CloudFront* parameters do not go with --no-cloudfront"
fi

command -v aws >/dev/null || die "the AWS CLI v2 is not installed: https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html"
region=${region:-${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}}
[ -n "$region" ] || die "no region: use --region"

# The receiver refuses every push when AllowList holds an entry it cannot read: check it here.
if [ -n "$allow" ] && command -v python3 >/dev/null; then
  python3 -c 'import ipaddress, sys
for p in sys.argv[1].split(","):
    if p.strip():
        ipaddress.ip_network(p.strip(), strict=False)' "$allow" 2>/dev/null ||
    die "AllowList=$allow: give addresses or CIDRs, with commas between them"
fi

here=$(cd "$(dirname "$0")" && pwd)
cf_stack="$stack-cloudfront"
owner="$region/$stack"
account=$(aws sts get-caller-identity --query Account --output text)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# stack_status NAME REGION: the stack's status, or nothing when there is no such stack.
stack_status() {
  aws cloudformation describe-stacks --region "$2" --stack-name "$1" \
    --query 'Stacks[0].StackStatus' --output text 2>/dev/null || true
}

# stack_output NAME REGION KEY and stack_param NAME REGION KEY: a value, or nothing. (The CLI
# prints None for a stack without outputs.)
stack_output() {
  local v
  v=$(aws cloudformation describe-stacks --region "$2" --stack-name "$1" \
    --query "Stacks[0].Outputs[?OutputKey=='$3'].OutputValue" --output text 2>/dev/null || true)
  [ "$v" = None ] || echo "$v"
}

stack_param() {
  local v
  v=$(aws cloudformation describe-stacks --region "$2" --stack-name "$1" \
    --query "Stacks[0].Parameters[?ParameterKey=='$3'].ParameterValue" --output text 2>/dev/null || true)
  [ "$v" = None ] || echo "$v"
}

# stack_tag NAME REGION KEY: the value of a stack tag, or nothing.
stack_tag() {
  local v
  v=$(aws cloudformation describe-stacks --region "$2" --stack-name "$1" \
    --query "Stacks[0].Tags[?Key=='$3'].Value" --output text 2>/dev/null || true)
  [ "$v" = None ] || echo "$v"
}

# given KEY [Key=Value ...]: true when one of the Key=Value arguments sets KEY.
given() {
  local k=$1 kv
  shift
  for kv in "$@"; do
    [ "${kv%%=*}" != "$k" ] || return 0
  done
  return 1
}

# merge_arns BASE DROP ADD: the comma-separated ARNs of BASE without those in DROP, then those of
# ADD, without duplicates.
merge_arns() {
  local out="," a
  local -a items
  IFS=, read -r -a items <<<"$1"
  for a in ${items[@]+"${items[@]}"}; do
    a=${a// /}
    [ -n "$a" ] || continue
    case ",${2// /}," in *",$a,"*) continue ;; esac
    case "$out" in *",$a,"*) continue ;; esac
    out="$out$a,"
  done
  IFS=, read -r -a items <<<"$3"
  for a in ${items[@]+"${items[@]}"}; do
    a=${a// /}
    [ -n "$a" ] || continue
    case "$out" in *",$a,"*) continue ;; esac
    out="$out$a,"
  done
  out=${out#,}
  echo "${out%,}"
}

# cf_named_arns ARNS: the ARNs in ARNS (comma-separated) of the IP sets that a CloudFront target
# with NamePrefix $prefix makes: $prefix-ipv4 and $prefix-ipv6 in us-east-1.
cf_named_arns() {
  local out="" a
  local -a items
  IFS=, read -r -a items <<<"$1"
  for a in ${items[@]+"${items[@]}"}; do
    a=${a// /}
    case "$a" in
      arn:*:wafv2:"$CF_REGION":*:global/ipset/"$prefix"-ipv[46]/*) out="$out,$a" ;;
    esac
  done
  echo "${out#,}"
}

# stale_arns ARNS REF: the ARNs in ARNS (comma-separated) that are not in REF, but have the account,
# region, scope and name of an ARN in REF. AWS WAF names are unique in an account, region and scope,
# so these IP sets were deleted (for example, with their target stack in the console).
stale_arns() {
  local out="" a r
  local -a items refs
  IFS=, read -r -a items <<<"$1"
  IFS=, read -r -a refs <<<"$2"
  for a in ${items[@]+"${items[@]}"}; do
    a=${a// /}
    [ -n "$a" ] || continue
    for r in ${refs[@]+"${refs[@]}"}; do
      r=${r// /}
      if [ -n "$r" ] && [ "$a" != "$r" ] && [ "${a%/*}" = "${r%/*}" ]; then
        case ",${2// /}," in *",$a,"*) ;; *) out="$out,$a" ;; esac
        break
      fi
    done
  done
  echo "${out#,}"
}

# target_arns NAME REGION: the two IP set ARNs of a target stack, comma-separated, or nothing.
target_arns() {
  local v4 v6
  v4=$(stack_output "$1" "$2" IPv4SetArn)
  v6=$(stack_output "$1" "$2" IPv6SetArn)
  if [ -n "$v4" ] && [ -n "$v6" ]; then
    echo "$v4,$v6"
  fi
}

# ensure_bucket REGION: a private bucket for the packaged code in REGION. Sets $bucket.
ensure_bucket() {
  local r=$1
  bucket="$prefix-artifacts-$account-$r"
  if aws s3api head-bucket --bucket "$bucket" --expected-bucket-owner "$account" --region "$r" >/dev/null 2>&1; then
    return
  fi
  echo "Creating the artifacts bucket s3://$bucket"
  if [ "$r" = us-east-1 ]; then
    aws s3api create-bucket --bucket "$bucket" --region "$r" >/dev/null
  else
    aws s3api create-bucket --bucket "$bucket" --region "$r" \
      --create-bucket-configuration "LocationConstraint=$r" >/dev/null
  fi
  aws s3api wait bucket-exists --bucket "$bucket" --region "$r"
  aws s3api put-public-access-block --bucket "$bucket" --region "$r" \
    --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  aws s3api put-bucket-ownership-controls --bucket "$bucket" --region "$r" \
    --ownership-controls 'Rules=[{ObjectOwnership=BucketOwnerEnforced}]'
  aws s3api put-bucket-encryption --bucket "$bucket" --region "$r" \
    --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
  aws s3api put-bucket-policy --bucket "$bucket" --region "$r" --policy "{
    \"Version\": \"2012-10-17\",
    \"Statement\": [{\"Sid\": \"TLSOnly\", \"Effect\": \"Deny\", \"Principal\": \"*\", \"Action\": \"s3:*\",
      \"Resource\": [\"arn:aws:s3:::$bucket\", \"arn:aws:s3:::$bucket/*\"],
      \"Condition\": {\"Bool\": {\"aws:SecureTransport\": \"false\"}}}]
  }"
}

# deploy_stack NAME REGION TEMPLATE TAG [Key=Value ...]: package TEMPLATE (with the code and, for
# template.yaml, the nested target.yaml) and create or update the stack. TAG is a stack tag
# (Key=Value), or empty.
deploy_stack() {
  local name=$1 r=$2 tpl=$3 tag=$4 status k v
  shift 4
  status=$(stack_status "$name" "$r")
  case "$status" in
    "" | CREATE_COMPLETE | UPDATE_COMPLETE | UPDATE_ROLLBACK_COMPLETE | IMPORT_COMPLETE | IMPORT_ROLLBACK_COMPLETE | REVIEW_IN_PROGRESS) ;;
    ROLLBACK_COMPLETE)
      # The first create failed. The stack holds no resources, but CloudFormation cannot update
      # it: delete it, and create it again with the values of the failed create that are not given now.
      while IFS=$'\t' read -r k v; do
        [ -n "$k" ] && [ "$k" != None ] || continue
        given "$k" "$@" || set -- "$@" "$k=$v"
      done < <(aws cloudformation describe-stacks --region "$r" --stack-name "$name" \
        --query 'Stacks[0].Parameters[].[ParameterKey,ParameterValue]' --output text)
      echo "Stack $name in $r is in ROLLBACK_COMPLETE (its first create failed). Deleting it, to create it again."
      aws cloudformation delete-stack --region "$r" --stack-name "$name"
      aws cloudformation wait stack-delete-complete --region "$r" --stack-name "$name"
      ;;
    *_IN_PROGRESS)
      die "stack $name in $r is in $status. Wait until that operation ends, then run this script again." ;;
    UPDATE_ROLLBACK_FAILED)
      die "stack $name in $r is in UPDATE_ROLLBACK_FAILED, and CloudFormation cannot update it. In the CloudFormation console ($r), choose Stack actions, Continue update rollback. Then run this script again." ;;
    DELETE_FAILED)
      die "stack $name in $r is in DELETE_FAILED: an earlier delete failed. See its events in the CloudFormation console ($r) and remove the cause. Then delete the stack again (for the CloudFront target, run this script with --no-cloudfront)." ;;
    *)
      die "stack $name in $r is in $status, and CloudFormation cannot update it. See its events in the CloudFormation console ($r), delete the stack, then run this script again." ;;
  esac
  ensure_bucket "$r"
  echo "Deploying stack $name in $r"
  aws cloudformation package --region "$r" \
    --template-file "$here/$tpl" \
    --s3-bucket "$bucket" --s3-prefix "$name" \
    --output-template-file "$work/$name.yaml" >/dev/null
  local overrides=() tags=()
  if [ $# -gt 0 ]; then
    overrides=(--parameter-overrides "$@")
  fi
  if [ -n "$tag" ]; then
    tags=(--tags "$tag")
  fi
  aws cloudformation deploy --region "$r" \
    --stack-name "$name" \
    --template-file "$work/$name.yaml" \
    --capabilities CAPABILITY_IAM CAPABILITY_AUTO_EXPAND \
    --no-fail-on-empty-changeset \
    ${overrides[@]+"${overrides[@]}"} \
    ${tags[@]+"${tags[@]}"}
}

main_status=$(stack_status "$stack" "$region")
if [ -n "$main_status" ] && [ -n "$(stack_param "$stack" "$region" WafScope)" ]; then
  die "stack $stack in $region is from an earlier version of this package (it has WafScope).
The IP sets and the rule group are now in a nested target stack, with the same names, so this
update would fail. Deploy the new version as a second stack (another --stack and NamePrefix), put
its rule group in your web ACL in place of the old one, set La Brea's -feed-push-url to its
CollectionUrl and LABREA_FEED_PUSH_TOKEN to its token, then delete the old stack. Guide: $GUIDE"
fi

# Without NamePrefix=, the NamePrefix of the main stack: for the names of the artifacts buckets and
# of a new CloudFront target.
main_prefix=""
if [ -z "$prefix_given" ] && [ -n "$main_status" ]; then
  main_prefix=$(stack_param "$stack" "$region" NamePrefix)
  prefix=${main_prefix:-$prefix}
fi

# The IP sets of the CloudFront target as the main stack knows them now: they leave
# ExtraIPSetArns when the target goes, or when it gets new ones.
cf_status=$(stack_status "$cf_stack" "$CF_REGION")
cf_old=""
if [ -n "$cf_status" ]; then
  cf_old=$(target_arns "$cf_stack" "$CF_REGION")
  # The CloudFront target belongs to the main stack in its tag. A target without the tag (made by
  # hand) belongs to this main stack when this main stack writes its IP sets.
  cf_owner=$(stack_tag "$cf_stack" "$CF_REGION" "$OWNER_TAG")
  if [ -z "$cf_owner" ] && [ -n "$cf_old" ] && [ -n "$main_status" ] &&
    [ -z "$(merge_arns "$cf_old" "$(stack_param "$stack" "$region" ExtraIPSetArns)" "")" ]; then
    cf_owner=$owner
  fi
  if [ -z "$cf_owner" ]; then
    die "stack $cf_stack in $CF_REGION has no tag $OWNER_TAG, and stack $stack in $region does not write its IP sets.
The script changes only the CloudFront target of this main stack. Give this main stack another
--stack name, or delete $cf_stack. Guide: $GUIDE"
  elif [ "$cf_owner" != "$owner" ]; then
    die "stack $cf_stack in $CF_REGION is the CloudFront target of the main stack $cf_owner (region/name),
not of $stack in $region. One receiver writes a CloudFront target: a second receiver would write
its own list over it. Give this main stack another --stack name. To change that CloudFront target,
run this script with the region and the stack of its main stack. Guide: $GUIDE"
  fi
fi

case "$cloudfront" in
  on) cf_mode=deploy ;;
  off) cf_mode=remove ;;
  *)
    case "$cf_status" in
      "")
        [ -z "$cf_given" ] || die "CloudFront* parameters need --cloudfront (there is no stack $cf_stack in $CF_REGION)"
        cf_mode=none
        ;;
      ROLLBACK_COMPLETE | DELETE_FAILED)
        # a target whose first create or whose delete failed: change it only when asked
        if [ -n "$cf_given" ]; then
          cf_mode=deploy
        else
          cf_mode=none
          echo "deploy.sh: stack $cf_stack in $CF_REGION is in $cf_status. This run leaves it as it is, and the receiver does not write its IP sets. Run this script with --cloudfront to make the CloudFront target again, or with --no-cloudfront to delete it." >&2
        fi
        ;;
      *) cf_mode=deploy ;;
    esac
    ;;
esac

# 1. The CloudFront target first: the main stack needs its IP set ARNs.
cf_new=""
if [ "$cf_mode" = deploy ]; then
  # A new CloudFront target (or one whose first create failed) gets the NamePrefix of the main stack.
  if [ -n "$main_prefix" ]; then
    case "$cf_status" in "" | ROLLBACK_COMPLETE) cf_params+=("NamePrefix=$main_prefix") ;; esac
  fi
  deploy_stack "$cf_stack" "$CF_REGION" target.yaml "$OWNER_TAG=$owner" Scope=CLOUDFRONT ${cf_params[@]+"${cf_params[@]}"}
  cf_new=$(target_arns "$cf_stack" "$CF_REGION")
  [ -n "$cf_new" ] || die "stack $cf_stack in $CF_REGION has no IPv4SetArn and IPv6SetArn outputs"
fi

# 2. The main stack, with the CloudFront IP sets in ExtraIPSetArns (or without them).
if [ -n "$extra_given" ]; then
  extra_base=$user_extra
elif [ -n "$main_status" ]; then
  extra_base=$(stack_param "$stack" "$region" ExtraIPSetArns)
else
  extra_base=""
fi
# Remove the ARNs of earlier CloudFront IP sets. If not, the receiver goes on writing IP sets that
# do not exist, and each sweep fails. --no-cloudfront when the target stack is gone (for example,
# deleted in the console) or shows no IP sets: remove the ARNs with the names of its IP sets. In
# the other runs: remove the ARNs with the names of the IP sets of the target but with other IDs
# (the target stack was deleted and made again).
if [ "$cf_mode" = remove ] && [ -z "$cf_old" ]; then
  cf_stale=$(cf_named_arns "$extra_base")
  [ -z "$cf_stale" ] || echo "Removing the IP sets of the CloudFront target from ExtraIPSetArns: $cf_stale"
else
  cf_stale=$(stale_arns "$extra_base" "$(merge_arns "$cf_old" "" "$cf_new")")
  [ -z "$cf_stale" ] || echo "Removing IP sets of the CloudFront target that do not exist from ExtraIPSetArns: $cf_stale"
fi
extra=$(merge_arns "$extra_base" "$(merge_arns "$cf_old" "" "$cf_stale")" "$cf_new")
if [ -n "$extra" ] || [ -n "$main_status" ] || [ -n "$extra_given" ]; then
  main_params+=("ExtraIPSetArns=$extra")
fi
deploy_stack "$stack" "$region" template.yaml "" ${main_params[@]+"${main_params[@]}"}

# 3. --no-cloudfront: the receiver no longer writes the CloudFront IP sets. Delete their stack.
if [ "$cf_mode" = remove ]; then
  if [ -z "$cf_status" ]; then
    echo "There is no stack $cf_stack in $CF_REGION: nothing to delete."
  else
    echo "Deleting stack $cf_stack in $CF_REGION"
    if ! aws cloudformation delete-stack --region "$CF_REGION" --stack-name "$cf_stack" ||
      ! aws cloudformation wait stack-delete-complete --region "$CF_REGION" --stack-name "$cf_stack"; then
      reasons=$(aws cloudformation describe-stack-events --region "$CF_REGION" --stack-name "$cf_stack" \
        --query "StackEvents[?ResourceStatus=='DELETE_FAILED'].[LogicalResourceId,ResourceStatusReason]" \
        --output text 2>/dev/null | head -n 5 || true)
      die "could not delete stack $cf_stack in $CF_REGION.
${reasons:-See its events in the CloudFormation console (us-east-1).}
The receiver no longer writes its IP sets. A web ACL that the stack made (CloudFrontCreateWebAcl=true)
cannot be deleted while a CloudFront distribution uses it: remove the web ACL from the distribution,
then run this script again with --no-cloudfront."
    fi
    echo "Deleted stack $cf_stack."
  fi
fi

# The command to change the stacks later: the same region and stack (another one makes a second
# stack), and the same NamePrefix, so that the same artifacts buckets are used.
again="$0 --stack $stack --region $region"
if [ "$prefix" != labrea ]; then
  again="$again NamePrefix=$prefix"
fi

echo
echo "Stack $stack ($region):"
aws cloudformation describe-stacks --region "$region" --stack-name "$stack" \
  --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' --output table
if [ "$cf_mode" = deploy ]; then
  echo "Stack $cf_stack ($CF_REGION):"
  aws cloudformation describe-stacks --region "$CF_REGION" --stack-name "$cf_stack" \
    --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' --output table
fi

# connection NAME REGION: how the rule group of a target stack joins a web ACL.
connection() {
  local acl group
  acl=$(stack_output "$1" "$2" WebAclArn)
  group=$(stack_output "$1" "$2" RuleGroupArn)
  if [ -z "$acl" ]; then
    echo "add rule group $group to your web ACL (same scope and region)."
  elif [ -n "$(stack_param "$1" "$2" WebAclArn)" ]; then
    echo "the stack added the rule group to web ACL $acl."
  else
    echo "the stack made web ACL $acl. Associate your resources with it."
  fi
}

# rule_action NAME REGION: the RuleAction of a target stack (COUNT, its default, when it shows none).
rule_action() {
  local v
  v=$(stack_param "$1" "$2" RuleAction)
  echo "${v:-COUNT}"
}

main_conn=""
main_action=""
if [ -n "$(stack_output "$stack" "$region" RuleGroupArn)" ]; then
  main_conn="       Regional ($region): $(connection "$stack" "$region")"
  main_action=$(rule_action "$stack" "$region")
fi
cf_conn=""
cf_action=""
if [ "$cf_mode" = deploy ]; then
  cf_conn="       CloudFront ($CF_REGION, stack $cf_stack): $(connection "$cf_stack" "$CF_REGION")"
  cf_action=$(rule_action "$cf_stack" "$CF_REGION")
fi
# The RuleAction of the rule groups that this run deployed: COUNT, BLOCK, mixed, or empty (none).
action=${main_action:-$cf_action}
if [ -n "$main_action" ] && [ -n "$cf_action" ] && [ "$main_action" != "$cf_action" ]; then
  action=mixed
fi

cat <<EOF

Next steps:
  1. Read the token:
       $(stack_output "$stack" "$region" TokenCommand)
  2. On La Brea, set the token in LABREA_FEED_PUSH_TOKEN and start it with
       -feed-push-url $(stack_output "$stack" "$region" CollectionUrl)
     La Brea must reach that URL over HTTPS (port 443).
  3. Connect the rule groups to your web ACLs:
EOF
[ -z "$main_conn" ] || echo "$main_conn"
[ -z "$cf_conn" ] || echo "$cf_conn"
case "$action" in
  COUNT)
    cat <<EOF
  4. The rule groups count (RuleAction=COUNT). To block when the counts look right, or to
     change another value, run this script again with the same region and stack. It updates the
     CloudFront target too, when there is one:
       $again RuleAction=BLOCK
EOF
    ;;
  BLOCK)
    cat <<EOF
  4. The rule groups block (RuleAction=BLOCK). To count again, or to change another value, run
     this script again with the same region and stack. It updates the CloudFront target too, when
     there is one:
       $again RuleAction=COUNT
EOF
    ;;
  mixed)
    cat <<EOF
  4. The regional rule group has RuleAction=$main_action, and the CloudFront rule group has
     RuleAction=$cf_action. To give both the same action, or to change another value, run this
     script again with the same region and stack. It updates the CloudFront target too:
       $again RuleAction=COUNT
       $again RuleAction=BLOCK
EOF
    ;;
  *)
    cat <<EOF
  4. To change a value, run this script again with the same region and stack:
       $again
EOF
    ;;
esac
if [ "$cf_mode" = deploy ]; then
  echo "     To remove the CloudFront target:"
  echo "       $again --no-cloudfront"
else
  echo "     To add a CloudFront target (a stack in $CF_REGION):"
  echo "       $again --cloudfront"
fi
echo "  Guide: $GUIDE"
