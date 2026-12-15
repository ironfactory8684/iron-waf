#!/usr/bin/env python3
"""Check whether the pinned WAF image is behind upstream and list recent security advisories. Read-only.

Run weekly, e.g. from cron: python3 scripts/check_updates.py
Exit 0: up to date. 10: a newer CRS release, or an advisory not fixed in the pinned versions. 1: the check failed.
With ALERT_WEBHOOK_URL set, the report is also posted (Slack-compatible {"text"}) when the exit code is 10.
Updating stays a manual, tested change: edit the digest in compose.yaml and run tests/integration.py.
"""
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

HUB = "https://hub.docker.com/v2/repositories/owasp/modsecurity-crs/tags?page_size=100&name=nginx"
REPOS = {"OWASP CRS": "coreruleset/coreruleset", "ModSecurity": "owasp-modsecurity/ModSecurity"}
VERSION_TAG = re.compile(r"^(\d+\.\d+\.\d+)-nginx-(\d{12})$")  # e.g. 4.30.0-nginx-202610180210


def get(url):
    request = urllib.request.Request(url, headers={"User-Agent": "waf-update-check", "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def version(text):
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


def affects(advisory, running):
    """True unless a patched version on the running major line is already installed."""
    for vuln in advisory.get("vulnerabilities") or [{}]:
        patched = version(vuln.get("patched_versions") or "")
        if not patched:
            if not re.search(r"\b2\.", vuln.get("vulnerable_version_range") or "") or running[0] == 2:
                return True  # No fix published for this line.
        elif patched[0] == running[0]:
            return running < patched
    return False


def main():
    compose = (Path(__file__).parents[1] / "compose.yaml").read_text()
    pinned = re.search(r"owasp/modsecurity-crs@(sha256:[0-9a-f]{64})", compose).group(1)
    engine = version(re.search(r"ModSecurity (\d+\.\d+\.\d+)", compose).group(1))
    tags, url = [], HUB
    for _ in range(5):  # The pinned build is usually on the first page; stop early once found.
        page = get(url)
        tags += page["results"]
        url = page.get("next")
        if not url or any(t.get("digest") == pinned for t in tags):
            break
    current = next((VERSION_TAG.match(t["name"]) for t in tags if t.get("digest") == pinned and VERSION_TAG.match(t["name"])), None)
    newest = max((VERSION_TAG.match(t["name"]) for t in tags if VERSION_TAG.match(t["name"])), key=lambda m: (version(m[1]), m[2]))
    release = get(f"https://api.github.com/repos/{REPOS['OWASP CRS']}/releases/latest")["tag_name"]
    lines, attention = [], False
    if current:
        lines.append(f"고정 이미지: CRS {current[1]}, 빌드 {current[2]}")
    else:
        lines.append("고정 이미지: Docker Hub 최근 태그에서 찾지 못함(오래된 빌드일 수 있음)")
        attention = True
    lines.append(f"최신 이미지: CRS {newest[1]}, 빌드 {newest[2]} ({newest[0]})")
    lines.append(f"CRS 최신 릴리스: {release}")
    if current and version(release) > version(current[1]):
        lines.append("→ 새 CRS 릴리스가 있습니다. 공지 확인 후 이미지 갱신과 통합 테스트를 진행하세요.")
        attention = True
    elif current and newest[2] > current[2]:
        lines.append("→ 같은 CRS의 새 빌드가 있습니다(기반 이미지·Nginx 보안 패치 가능). 월 1회 갱신을 권장합니다.")
    running = {"OWASP CRS": version(current[1]) if current else (0, 0, 0), "ModSecurity": engine}
    since = datetime.now(timezone.utc) - timedelta(days=180)
    for name, repo in REPOS.items():
        fixed = 0
        for advisory in get(f"https://api.github.com/repos/{repo}/security-advisories?per_page=20&sort=published"):
            published = datetime.fromisoformat(advisory["published_at"].replace("Z", "+00:00"))
            if published < since:
                continue
            if not affects(advisory, running[name]):
                fixed += 1
                continue
            attention = True
            lines.append(f"미해결 보안 공지 {name} {advisory['ghsa_id']} [{advisory.get('severity')}] "
                         f"{published:%Y-%m-%d} {advisory.get('summary', '')[:120]} {advisory.get('html_url', '')}")
        lines.append(f"{name}: 최근 180일 공지 중 고정 버전에 이미 반영된 것 {fixed}건")
    report = "\n".join(lines)
    print(report)
    webhook = os.environ.get("ALERT_WEBHOOK_URL")
    if attention and webhook:
        body = json.dumps({"text": "[WAF] 업데이트 확인 필요\n" + report}).encode()
        urllib.request.urlopen(urllib.request.Request(webhook, data=body, headers={"Content-Type": "application/json"}), timeout=10)
    return 10 if attention else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, AttributeError) as error:
        print(f"업데이트 확인 실패: {error}", file=sys.stderr)
        sys.exit(1)
