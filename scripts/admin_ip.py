#!/usr/bin/env python3
"""Apply the admin UI's admin IP list (rule 10110) to the running WAF, and in UI-managed mode to the host Nginx too.
Standard library only.

Operators add and remove addresses on the admin UI's "허용 IP" page; the UI has no Docker access, so this script
runs on the host every minute (cron) and after a deploy copies the Git list. It asks the admin container
for the active addresses, writes them below a marker line in the deployed rules/admin-ips.txt and reloads Nginx
inside the WAF container when the list changed. Nothing is recreated, so no request is dropped.

Where the lines above the marker come from, by .env:
  ADMIN_IPS_NGINX_WRITE=<path>  UI-managed: the admin UI is the only list. Nothing above the marker, and the host
                                Nginx allowlist at <path> is written from the same entries ("allow IP; # memo",
                                "deny all;"), checked with nginx -t and reloaded; a failed check puts the old file back.
                                An empty UI list changes nothing (no lockout).
  ADMIN_IPS_NGINX_FILE=<path>   follow an allowlist someone else writes (e.g. a CI job).
  neither                       the Git list (rules/admin-ips.txt).

  admin_ip.py [--no-reload]
"""
import ipaddress
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(os.environ.get("APP_DIR") or Path(__file__).resolve().parents[1])
ACTIVE = ROOT / "rules" / "admin-ips.txt"
APPLIED = ROOT / "admin-ips.applied"  # The list as of the last successful reload; a failed run is retried next time.
MOUNTED = "/etc/modsecurity.d/waf-admin-ips.txt"
# Everything below this line in the active file belongs to this script. Bare addresses only: ModSecurity 3.0.17
# fails to load "IP  # comment" lines, which makes the reload fail.
MARK = "# --- temporary, managed by scripts/admin_ip.py: do not edit below ---"


def compose(*args):
    return subprocess.run(["docker", "compose", *args], cwd=ROOT, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def parse_ip(text):
    """The UI validates too; checking again here means a compromised UI still cannot open a wide range."""
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    if net.prefixlen < (24 if net.version == 4 else 64):
        return None
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def conf(key):
    """One value from the deployed .env, read without sourcing it."""
    env = ROOT / ".env"
    lines = env.read_text(encoding="utf-8").splitlines() if env.exists() else []
    values = [line.split("=", 1)[1].strip().strip("'\"") for line in lines if line.startswith(key + "=")]
    return values[-1] if values else ""


def nginx_allowlist(path):
    """Addresses in a host Nginx allowlist, file order, no duplicates. None when unreadable or empty, so the caller
    keeps the current list rather than locking every admin out."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return None
    found = []
    for line in text.splitlines():
        match = re.match(r"\s*allow\s+([^\s;#]+)\s*;", line)
        try:
            net = ipaddress.ip_network(match.group(1), strict=False) if match else None
        except ValueError:
            continue
        if net and net.prefixlen:  # "allow all" is not an address (skipped above); a /0 range is refused here
            found.append(str(net.network_address) if net.num_addresses == 1 else str(net))
    return list(dict.fromkeys(found)) or None


def active_entries():
    """(address, memo) pairs the admin UI has active, permanent and dated."""
    result = compose("exec", "-T", "admin", "python", "-B", "/app/app.py", "active-ips", "--notes")
    if result.returncode:
        # Leave the list as it is: an unreachable UI must not lock out people who were allowed.
        sys.exit(f"관리 화면에서 허용 IP를 읽지 못해 목록을 그대로 둡니다.\n{result.stdout}")
    pairs = (line.partition("\t") for line in result.stdout.splitlines())
    return [(ip, note) for ip, note in ((parse_ip(raw), memo) for raw, _, memo in pairs) if ip]


def active_ips():
    return [ip for ip, _ in active_entries()]


def nginx_note(note):
    """A memo as it may appear after '#' in an Nginx file: no line break, ';', '{' or quote can reach the config."""
    return " ".join(re.sub(r"[^\w .@()/-]", " ", note or "").split())[:80]


def render_nginx(entries):
    lines = ["# Managed by the WAF admin UI (허용 IP). Edits here are overwritten within a minute."]
    for ip, note in entries:
        memo = nginx_note(note)
        lines.append(f"allow {ip};" + (f" # {memo}" if memo else ""))
    return "\n".join(lines + ["deny all;"]) + "\n"


def host_nginx(*args):
    command = ["nginx", *args] if os.geteuid() == 0 else ["sudo", "-n", "nginx", *args]
    return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def write_nginx(path, entries):
    """Write the host Nginx allowlist, check it and reload. Any failure puts the previous file back and stops the run,
    so the WAF list is not changed either and the next run tries again."""
    target = Path(path)
    text = render_nginx(entries)
    old = target.read_text(encoding="utf-8") if target.exists() else None
    if text == old:
        return False
    target.write_text(text, encoding="utf-8")
    for step in (("-t",), ("-s", "reload")):
        result = host_nginx(*step)
        if result.returncode:
            if old is None:
                target.unlink()
            else:
                target.write_text(old, encoding="utf-8")
            sys.exit(f"서버 Nginx {' '.join(step)} 실패로 허용 목록을 이전 상태로 되돌렸습니다.\n{result.stdout}")
    return True


def sync(reload=True):
    current = ACTIVE.read_text(encoding="utf-8")
    lines = current.splitlines()
    if MARK in lines:
        lines = lines[:lines.index(MARK)]
    while lines and not lines[-1].strip():
        lines.pop()
    managed = conf("ADMIN_IPS_NGINX_WRITE")
    if managed:
        entries = active_entries()
        if not entries:
            sys.exit("관리 화면의 허용 목록이 비어 있어 아무것도 바꾸지 않습니다(잠금 방지). 먼저 기존 목록을 가져오세요.")
        if reload:  # Deploys call --no-reload before the containers are up; the next cron run writes Nginx.
            write_nginx(managed, entries)
        lines = ["# 관리 화면(허용 IP)이 관리하는 목록입니다. 직접 고치지 않습니다."]
        wanted = sorted({ip for ip, _ in entries})
    else:
        wanted = sorted({ip for ip in map(parse_ip, active_ips()) if ip})
    source = conf("ADMIN_IPS_NGINX_FILE")
    if source and not managed:
        permanent = nginx_allowlist(source)
        if permanent is None:
            print(f"{source}에서 허용 IP를 읽지 못해 상시 목록을 그대로 둡니다.", file=sys.stderr)
        else:
            lines = [f"# 상시 목록: {source} 를 따름. 수정은 그 파일을 만드는 곳에서"] + permanent
    if wanted:
        lines += [MARK] + wanted
    text = "\n".join(lines) + "\n"
    if text == current and APPLIED.exists() and APPLIED.read_text(encoding="utf-8") == text:
        return False
    if text != current:
        # Written in place: the container's bind mount follows the inode, so a replaced file would stay invisible.
        with ACTIVE.open("w", encoding="utf-8") as handle:
            handle.write(text)
    if reload:
        # Reload only once the container sees the new list: a shared-folder mount (Docker Desktop, Colima) can lag,
        # and a file replaced by a copy is never seen until the container is recreated.
        for _ in range(20):
            if compose("exec", "-T", "waf", "cat", MOUNTED).stdout == text:
                break
            time.sleep(0.5)
        else:
            sys.exit(f"WAF 컨테이너가 바뀐 목록을 보지 못합니다. 파일이 교체됐다면 재생성하세요: "
                     f"cd {ROOT} && docker compose up -d --force-recreate --wait")
        result = compose("exec", "-T", "waf", "nginx", "-s", "reload")
        if result.returncode:
            sys.exit(f"WAF 리로드에 실패했습니다. 다음 실행 때 다시 시도합니다.\n{result.stdout}")
    APPLIED.write_text(text, encoding="utf-8")
    return True


if __name__ == "__main__":
    if sync(reload="--no-reload" not in sys.argv[1:]):
        print(f"{datetime.now():%Y-%m-%d %H:%M:%S} 관리자 허용 IP 목록 갱신")
