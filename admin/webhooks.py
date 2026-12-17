"""Administrator-managed destinations and per-destination alert delivery."""

import hashlib
import http.client
import json
import re
import time
import urllib.request
from urllib.parse import parse_qs, urlsplit

LABELS = {
    "teams": "Microsoft Teams",
    "slack": "Slack",
    "discord": "Discord",
    "google": "Google Chat",
}
TEAMS_HOSTS = (
    "logic.azure.com",
    "webhook.office.com",
    "powerplatform.com",
    "powerautomate.com",
)
DISCORD_HOSTS = (
    "discord.com",
    "discordapp.com",
    "canary.discord.com",
    "ptb.discord.com",
)


def init(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS webhook_channels (
            provider TEXT PRIMARY KEY, url TEXT NOT NULL, enabled INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS webhook_delivery (
            alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
            channel TEXT NOT NULL, fingerprint TEXT NOT NULL, attempts INTEGER DEFAULT 0,
            status INTEGER DEFAULT -1, PRIMARY KEY(alert_id,channel));
        CREATE INDEX IF NOT EXISTS webhook_pending ON webhook_delivery(status, attempts);
    """)


def detect(url):
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return "custom"
    if host in DISCORD_HOSTS:
        return "discord"
    if host in ("hooks.slack.com", "hooks.slack-gov.com"):
        return "slack"
    if host == "chat.googleapis.com":
        return "google"
    if any(host == h or host.endswith("." + h) for h in TEAMS_HOSTS):
        return "teams"
    return "custom"


def validate(provider, url):
    error = "선택한 서비스의 전체 HTTPS 웹훅 주소를 확인하세요."
    if (
        not url
        or len(url) > 4096
        or not re.fullmatch(r"[!-~]+", url)
        or "\\" in url
        or "#" in url
    ):
        raise ValueError(error)
    try:
        parsed = urlsplit(url)
        valid = (
            parsed.scheme == "https"
            and parsed.username is None
            and parsed.port in (None, 443)
            and provider in LABELS
            and detect(url) == provider
        )
    except ValueError:
        raise ValueError(error) from None
    path = parsed.path
    if provider == "slack":
        valid = valid and re.fullmatch(r"/services/[\w-]+/[\w-]+/[\w-]+", path)
    elif provider == "discord":
        valid = valid and re.fullmatch(
            r"/api/(?:v\d+/)?webhooks/\d+/[\w.-]+(?:/slack)?", path
        )
    elif provider == "google":
        valid = (
            valid
            and re.fullmatch(r"/v1/spaces/[\w-]+/messages", path)
            and {"key", "token"} <= parse_qs(parsed.query).keys()
        )
    elif provider == "teams":
        valid = valid and re.search(
            r"/(?:workflows/[^/]+/triggers/[^/]+/paths/invoke|webhookb2/.+)$",
            path,
            re.IGNORECASE,
        )
    if not valid or any(part in (".", "..") for part in path.split("/")):
        raise ValueError(error)


def payload(url, text):
    provider = detect(url)
    if provider == "discord" and not urlsplit(url).path.rstrip("/").endswith("/slack"):
        return {"content": text[:2000], "allowed_mentions": {"parse": []}}
    if provider != "teams":
        return {"text": text}
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [{"type": "TextBlock", "text": text, "wrap": True}],
                },
            }
        ],
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def send(url, text):
    try:
        request = urllib.request.Request(
            url,
            data=json.dumps(payload(url, text)).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.build_opener(NoRedirect).open(
            request, timeout=5
        ) as response:
            return 200 <= response.status < 300
    except (OSError, ValueError, http.client.HTTPException):
        return False


def channels(db, legacy):
    result = {"env": legacy} if legacy else {}
    for provider, url in db.execute(
        "SELECT provider,url FROM webhook_channels WHERE enabled=1"
    ):
        if url not in result.values():
            result[provider] = url
    return result


def fingerprint(url):
    return hashlib.sha256(url.encode()).hexdigest()


def enqueue(db, legacy, ts, kind, state, message):
    targets = channels(db, legacy)
    ident = db.execute(
        "INSERT INTO alerts(ts,kind,state,message,sent) VALUES(?,?,?,?,?)",
        (ts, kind, state, message, -1 if targets else None),
    ).lastrowid
    db.executemany(
        "INSERT INTO webhook_delivery(alert_id,channel,fingerprint) VALUES(?,?,?)",
        [(ident, k, fingerprint(url)) for k, url in targets.items()],
    )


def deliver(connect, legacy, server):
    with connect() as db:
        pending = db.execute("""SELECT d.alert_id,d.channel,d.fingerprint,a.kind,a.message
            FROM webhook_delivery d JOIN alerts a ON a.id=d.alert_id
            WHERE d.status IN (-1,0) AND d.attempts < 3
            ORDER BY d.attempts,d.alert_id LIMIT 50""").fetchall()
    for ident, key, signature, kind, message in pending:
        with connect() as db:
            url = channels(db, legacy).get(key)
        if not url or fingerprint(url) != signature:
            status = -2
        else:
            status = int(
                send(url, f"[WAF {server}] {message}" if kind == "policy" else message)
            )
        with connect() as db:
            db.execute(
                "UPDATE webhook_delivery SET status=?,attempts=attempts+1 WHERE alert_id=? AND channel=?",
                (status, ident, key),
            )
            db.execute(
                """UPDATE alerts SET sent=(SELECT CASE WHEN min(status)=1 THEN 1
                         WHEN max(status)=1 THEN 2 WHEN min(status)=-1 THEN -1 ELSE 0 END
                         FROM webhook_delivery WHERE alert_id=?) WHERE id=?""",
                (ident, ident),
            )


def change(app, form, user):
    provider, action = form.get("provider"), form.get("action")
    if provider not in LABELS or action not in (
        "save",
        "enable",
        "disable",
        "delete",
        "test",
    ):
        raise ValueError("알림 채널과 동작을 확인하세요.")
    with app.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT url FROM webhook_channels WHERE provider=?", (provider,)
        ).fetchone()
        if action == "save":
            url = form.get("url", "").strip()
            validate(provider, url)
            if url == app.ALERT_WEBHOOK:
                raise ValueError("이미 서버 환경 변수로 등록된 주소입니다.")
            db.execute(
                "INSERT OR REPLACE INTO webhook_channels VALUES(?,?,1)", (provider, url)
            )
        elif not row:
            raise ValueError("먼저 웹훅을 등록하세요.")
        elif action == "delete":
            db.execute("DELETE FROM webhook_channels WHERE provider=?", (provider,))
        elif action != "test":
            db.execute(
                "UPDATE webhook_channels SET enabled=? WHERE provider=?",
                (int(action == "enable"), provider),
            )
        label = {
            "save": "연결",
            "enable": "사용",
            "disable": "중지",
            "delete": "삭제",
            "test": "테스트 요청",
        }[action]
        db.execute(
            "INSERT INTO access_log(ts,user,action,detail) VALUES(?,?,?,?)",
            (int(time.time()), user, "webhook", f"{LABELS[provider]} · {label}"),
        )
    if action == "test":
        if not send(row[0], "[iron-waf] 알림 채널 연결 테스트"):
            raise ValueError(
                "테스트 전송에 실패했습니다. 웹훅 주소와 채널 권한을 확인하세요."
            )
        return "tested"
    return "changed"
