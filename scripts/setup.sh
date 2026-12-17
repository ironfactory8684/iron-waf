#!/bin/bash
# Prepare a new configuration. No containers are started and no existing secrets are read.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
file=.env
case "${1:-}" in
    demo) file=.env.demo ;;
    tls|lb) ;;
    *) echo "사용법: bash scripts/setup.sh demo|tls|lb 관리자아이디" >&2; exit 1 ;;
esac
if [ -e "$file" ] || [ -L "$file" ]; then
    echo "$file 파일이 있어 그대로 둡니다." >&2
    exit 1
fi
entry=$(python3 admin/app.py hash "${2:?관리자 아이디를 지정하세요.}")
# noclobber protects the file if another installer finished while the operator was typing.
set -C
{
    files="compose.yaml:compose.$1.yaml:compose.admin.yaml"
    if [ "$1" = demo ]; then files="$files:compose.policy.yaml"; fi
    echo "COMPOSE_FILE=$files"
    if [ "$1" = demo ]; then
        echo 'COMPOSE_PROJECT_NAME=iron-waf-preview'
        echo 'BACKEND=http://origin:8000'
        echo 'SERVER_NAME=localhost'
        echo 'BIND_ADDRESS=127.0.0.1'
        echo 'HTTP_PORT=18080'
        echo 'HTTPS_PORT=18443'
        echo 'MODSEC_RULE_ENGINE=DetectionOnly'
        echo 'ARCHIVE_PROVIDER=local'
    else
        cat .env.example
    fi
    printf '\nADMIN_USERS=%s\n' "$entry"
} > "$file"
echo "$file 생성 완료. 실행 전 연결 주소와 포트를 확인하세요."
