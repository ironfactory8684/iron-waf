#!/bin/bash
# Host cron. Only closed, compressed days are copied. Never remove bucket objects.
set -euo pipefail
APP_DIR="${APP_DIR:-/opt/waf}"
IMAGE="amazon/aws-cli:2.43.1@sha256:2de590534d04800079d89d571cd7721f7e4b17112e8775e4f7f1fc68609de6cc"
cd "$APP_DIR"

fail() { echo "archive sync: $*" >&2; exit 1; }
conf() {  # Read literal values only. Never source a deployment's .env.
    grep -E "^[[:space:]]*(export[[:space:]]+)?$1[[:space:]]*=" .env | tail -1 | cut -d= -f2- |
        sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/" || true
}
[ -r .env ] || fail ".env 파일을 읽을 수 없습니다."
case "${1:-}" in
    "") ;;
    --dry-run) ;;
    *) fail "사용법: archive_sync.sh [--dry-run]" ;;
esac
PROVIDER=$(conf ARCHIVE_PROVIDER)
BUCKET=$(conf ARCHIVE_S3_BUCKET)
ENDPOINT=$(conf ARCHIVE_S3_ENDPOINT)
REGION=$(conf ARCHIVE_S3_REGION)
# Old .env files selected a compatible endpoint or AWS by setting a bucket alone.
if [ -z "$PROVIDER" ]; then
    [ -n "$BUCKET" ] || exit 0
    if [ -n "$ENDPOINT" ]; then PROVIDER=s3; else PROVIDER=aws; fi
fi
case "$PROVIDER" in
    local) exit 0 ;;
    aws) [ -z "$ENDPOINT" ] || fail "AWS 사용 시 ARCHIVE_S3_ENDPOINT를 비우세요." ;;
    ncp)
        ENDPOINT="${ENDPOINT:-https://kr.object.ncloudstorage.com}"
        REGION="${REGION:-kr-standard}"
        [[ "$ENDPOINT" =~ ^https://[a-z0-9-]+\.object\.(ncloudstorage|ncpstorage)\.com/?$ ]] || fail "NCP 엔드포인트를 확인하세요."
        ;;
    s3) [[ "$ENDPOINT" =~ ^https?://[^[:space:]]+$ ]] || fail "ARCHIVE_S3_ENDPOINT를 확인하세요." ;;
    *) fail "ARCHIVE_PROVIDER는 local, aws, ncp, s3 중 하나여야 합니다." ;;
esac
[[ "$BUCKET" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]+$ ]] || fail "ARCHIVE_S3_BUCKET을 확인하세요."
DAYS=$(conf ADMIN_ARCHIVE_DAYS)
[[ "${DAYS:-365}" =~ ^[1-9][0-9]*$ ]] || fail "업로드에는 ADMIN_ARCHIVE_DAYS가 1 이상이어야 합니다."
PREFIX=$(conf ARCHIVE_S3_PREFIX); PREFIX="${PREFIX:-waf/}"
REGION="${REGION:-us-east-1}"
AWS_ACCESS_KEY_ID=$(conf S3_ACCESS_KEY)
AWS_SECRET_ACCESS_KEY=$(conf S3_SECRET_KEY)
AWS_SESSION_TOKEN=$(conf S3_SESSION_TOKEN)
if [ -z "$AWS_ACCESS_KEY_ID" ] || [ -z "$AWS_SECRET_ACCESS_KEY" ]; then
    # AWS can also use the EC2 instance role when the container has access to it.
    [ "$PROVIDER" = aws ] && [ -z "$AWS_ACCESS_KEY_ID$AWS_SECRET_ACCESS_KEY$AWS_SESSION_TOKEN" ] ||
        fail "S3_ACCESS_KEY와 S3_SECRET_KEY를 함께 설정하세요."
fi
export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
ADMIN=$(docker compose ps -q admin)
[ -n "$ADMIN" ] || fail "admin 컨테이너와 COMPOSE_FILE 설정을 확인하세요."
args=(s3 sync /data/archive "s3://$BUCKET/$PREFIX" --exclude '*' --include 'events-*.ndjson.gz' --no-follow-symlinks)
if [ -n "$ENDPOINT" ]; then args+=(--endpoint-url "$ENDPOINT"); fi
if [ "${1:-}" = --dry-run ]; then args+=(--dryrun); else args+=(--only-show-errors); fi
docker run --rm --volumes-from "$ADMIN:ro" \
    -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN -e AWS_DEFAULT_REGION="$REGION" \
    -e AWS_REQUEST_CHECKSUM_CALCULATION=when_required -e AWS_RESPONSE_CHECKSUM_VALIDATION=when_required \
    "$IMAGE" "${args[@]}"
echo "$(date '+%F %T') archive $PROVIDER ${1:-sync} completed"
