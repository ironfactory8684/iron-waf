#!/bin/bash
# DB-IP Lite 국가 파일(CC BY 4.0)을 이번 달 것으로 맞춘다. 배포 직후와 월 1회 cron으로 호출한다.
# 이번 달 파일이 이미 있으면 아무것도 하지 않는다. --restart: 새로 받았을 때만 관리 화면을 재시작한다.
# ponytail: 실패해도 0으로 끝난다. 국가 표시는 선택 기능이라 배포를 막지 않고, 다음 실행이 다시 시도한다.
set -uo pipefail
APP_DIR="${APP_DIR:-/opt/waf}"
NAME="dbip-country-lite-$(date +%Y-%m).csv.gz"
DEST="$APP_DIR/geoip/$NAME"

mkdir -p "$APP_DIR/geoip"  # 없으면 Docker가 root 소유로 만들어 이후 쓰기가 막힌다
[ -s "$DEST" ] && exit 0

# 임시 파일로 받아 gzip 검사 후 교체: 받다 만 파일을 관리 화면이 읽지 않게 한다
if curl -fsSL --max-time 120 -o "$DEST.tmp" "https://download.db-ip.com/free/$NAME" && gzip -t "$DEST.tmp"; then
    chmod 644 "$DEST.tmp"  # 관리 화면 컨테이너는 UID 101로 읽는다
    mv "$DEST.tmp" "$DEST"
    find "$APP_DIR/geoip" -name 'dbip-country-lite-*.csv.gz' ! -name "$NAME" -delete
    echo "$(date '+%F %T') geoip updated: $NAME"
    if [ "${1:-}" = "--restart" ]; then
        (cd "$APP_DIR" && docker compose restart admin)
    fi
else
    rm -f "$DEST.tmp"
    echo "$(date '+%F %T') WARN: geoip download failed ($NAME). 기존 파일을 계속 씁니다." >&2
fi
exit 0
