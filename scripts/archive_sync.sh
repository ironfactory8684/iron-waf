#!/bin/bash
# 관리 화면의 장기 보관 파일(admin-data 볼륨 archive/)을 S3 호환 Object Storage로 올린다. 일 1회 cron으로 실행한다.
# 압축이 끝난 지난 날짜(events-*.ndjson.gz)만 올리고, 오늘 파일은 다음 날 올린다. 버킷 쪽은 지우지 않으므로
# 서버는 ADMIN_ARCHIVE_DAYS를 짧게(예: 30) 두고 장기 보관 기간은 버킷의 수명 주기 정책으로 정한다.
# ponytail: 별도 설치 없이 공식 aws-cli 컨테이너가 관리 화면의 볼륨을 읽기 전용으로 붙여 s3 sync 한다.
#           실패하면 종료 코드 1로 로그에 남고 다음 날 다시 맞춘다. 로컬 보관 기간보다 오래 실패하면 그 날짜는 잃는다.
set -euo pipefail
APP_DIR="${APP_DIR:-/opt/waf}"
IMAGE="amazon/aws-cli:2.43.1@sha256:2de590534d04800079d89d571cd7721f7e4b17112e8775e4f7f1fc68609de6cc"
cd "$APP_DIR"

conf() {  # .env를 source하지 않는다($ 포함 해시). 따옴표만 벗긴다
    grep -E "^$1=" .env | tail -1 | cut -d= -f2- | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/" || true
}
BUCKET=$(conf ARCHIVE_S3_BUCKET)
[ -n "$BUCKET" ] || exit 0  # 설정하지 않으면 끈 상태
PREFIX=$(conf ARCHIVE_S3_PREFIX); PREFIX="${PREFIX:-waf/}"
ENDPOINT=$(conf ARCHIVE_S3_ENDPOINT)  # 비우면 AWS S3
REGION=$(conf ARCHIVE_S3_REGION); REGION="${REGION:-us-east-1}"
ADMIN=$(docker compose ps -q admin)
[ -n "$ADMIN" ] || { echo "$(date '+%F %T') ERROR: admin 컨테이너가 없습니다" >&2; exit 1; }

# 키는 명령줄 대신 환경 변수로 넘긴다(ps에 노출되지 않게). CHECKSUM 두 줄: aws-cli 2.23+의 기본 체크섬을
# 지원하지 않는 S3 호환 저장소에서 업로드가 실패하지 않게 한다.
AWS_ACCESS_KEY_ID=$(conf S3_ACCESS_KEY) AWS_SECRET_ACCESS_KEY=$(conf S3_SECRET_KEY) \
docker run --rm --volumes-from "$ADMIN:ro" \
    -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_DEFAULT_REGION="$REGION" \
    -e AWS_REQUEST_CHECKSUM_CALCULATION=when_required -e AWS_RESPONSE_CHECKSUM_VALIDATION=when_required \
    "$IMAGE" s3 sync /data/archive "s3://$BUCKET/$PREFIX" ${ENDPOINT:+--endpoint-url "$ENDPOINT"} \
    --exclude '*' --include 'events-*.ndjson.gz' --only-show-errors
echo "$(date '+%F %T') archive synced to s3://$BUCKET/$PREFIX"
