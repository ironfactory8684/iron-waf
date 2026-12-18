"""WAF adapter and admin UI."""
import ipaddress
import json
import sqlite3
import time

if __package__:
    from . import threat_intel as ti
else:
    import threat_intel as ti


def scheduler(connect):
    while True:
        try:
            ti.refresh(connect)
        except sqlite3.Error as exc:
            print("IP Reputation:", exc, flush=True)
        time.sleep(60)


def change(app, form, user):
    cmd = form.get("cmd")
    with app.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        s = ti.snapshot(db)
        if form.get("revision") != str(s["revision"]):
            raise ValueError("설정이 변경되었습니다. 새로고침하세요.")
        detail = ""
        if cmd in ("off", "observe", "block"):
            if cmd == "block" and (s["mode"] != "observe" or not s["stamp"]
                                   or s["applied"] != s["revision"] or s["error"]):
                raise ValueError("최신 관찰 목록을 먼저 적용하세요.")
            db.execute("UPDATE ti_source SET mode=? WHERE name='spamhaus'", (cmd,))
        elif cmd in ("add", "remove"):
            network = form.get("network", "").strip()
            if "%" in network:
                raise ValueError("인터페이스 식별자를 제외하세요.")
            detail = str(ipaddress.ip_network(network))
            if cmd == "add":
                if len(s["exceptions"]) >= 500:
                    raise ValueError("예외는 최대 500개입니다.")
                db.execute("INSERT OR IGNORE INTO ti_exceptions VALUES('spamhaus',?)", (detail,))
            else:
                db.execute("DELETE FROM ti_exceptions WHERE source='spamhaus' AND network=?", (detail,))
        elif cmd == "rollback" and s["previous"]:
            db.execute("DELETE FROM ti_versions WHERE source='spamhaus' AND stamp=?", (s["stamp"],))
            detail = str(s["previous"])
        else:
            raise ValueError("지원하지 않는 작업입니다.")
        db.execute("UPDATE ti_source SET revision=revision+1,changed=? WHERE name='spamhaus'", (int(time.time()),))
        db.execute("INSERT INTO access_log(ts,user,action,detail) VALUES(?,?,?,?)",
                   (int(time.time()), user, "reputation:"+cmd, detail))


def page(app, token, query, error=""):
    with app.connect() as db:
        db.execute("BEGIN")
        s = ti.snapshot(db)
        hits, denied = db.execute("""SELECT count(*), count(CASE WHEN blocked AND h.rule='10142' THEN 1 END)
            FROM hits h JOIN events e ON e.id=h.event_id WHERE h.rule IN ('10141','10142')
            AND ts>=?""", (int(time.time())-86400,)).fetchone()
    e = app.e
    def date(ts):
        return app.fmt_time(ts, True) if ts else "—"
    def action(cmd, label, extra=""):
        return (f'<form method="post" action="/reputation"><input type="hidden" name="csrf" value="{app.csrf_token(token)}">'
                f'<input type="hidden" name="revision" value="{s["revision"]}">{extra}'
                f'<button name="cmd" value="{cmd}">{label}</button></form>')
    modes = {"off":"사용 안 함", "observe":"관찰", "block":"차단"}
    ready = s["revision"] == s["applied"]
    controls = "".join(action(k,v) for k,v in modes.items() if k != s["mode"] and
                       (k != "block" or (ready and s["mode"]=="observe" and s["stamp"] and not s["error"])))
    if s["previous"]:
        controls += action("rollback", date(s["previous"])+" 목록 복구")
    q = query.get("q","").strip()[:80]
    result = ""
    if q:
        try:
            found = ti.lookup(s, q)
            for key,label in (("networks","DROP"),("exceptions","예외")):
                matches = found[key]
                result += f'<p>{label} {len(matches)}건 · {e(", ".join(matches[:30]))}</p>'
        except ValueError:
            result = "<p>IP 또는 CIDR을 확인하세요.</p>"
    exceptions = "".join(action("remove","삭제",f'{e(n)} <input type="hidden" name="network" value="{e(n)}">')
                         for n in s["exceptions"])
    credits = "".join(f'<p class="muted">IPv{v} · {date(m["timestamp"])} · {e(m["copyright"])}</p>'
                      for v,m in zip((4,6),s["metadata"]))
    issue = error or s["error"]
    warning = f'<div class="banner danger">{e(issue)}</div>' if issue else ""
    counts = sum(":" in n for n in s["networks"])
    return "IP Reputation", f"""<main><h1>IP Reputation</h1>{app.banners()}{warning}
    <div class="grid">{app.card(len(s['networks'])-counts,'IPv4 대역')}{app.card(counts,'IPv6 대역')}
    {app.card(hits,'24시간 일치')}{app.card(denied,'24시간 차단 모드 일치 중 차단')}</div>
    <section class="card"><h2>Spamhaus DROP · {modes[s['mode']]}</h2>
    <p>{'적용 완료' if ready else '호스트 적용 대기'} · 수집 {date(s['stamp'])} · 다음 수집 {date(s['due']) if s['mode']!='off' and s['due'] else ('1분 이내' if s['mode']!='off' else '—')} (KST)</p>
    <p>관찰 목록 적용 후 차단을 선택할 수 있습니다. 실제 차단은 엔진 On에서만 동작합니다.</p>
    <div class="filter">{controls}</div>{credits}<a href="https://www.spamhaus.org/drop/terms/">Spamhaus DROP 이용 조건</a></section>
    <div class="grid"><section class="card"><h2>저장 목록 검색</h2>
    <form><input name="q" value="{e(q)}" placeholder="IP 또는 CIDR" required><button>검색</button></form>
    <p class="muted">겹치는 대역을 각각 최대 30개 표시합니다.</p>{result}</section>
    <section class="card"><h2>평판 검사 예외</h2>{action('add','추가','<input name="network" required placeholder="IP 또는 CIDR">')}{exceptions}</section></div></main>"""


def sync(connect, args):
    with connect() as db:
        db.execute("BEGIN")
        if args:
            db.execute("UPDATE ti_source SET applied=? WHERE name='spamhaus' AND revision=?",
                       (int(args[0]), int(args[0])))
        else:
            print(json.dumps(ti.snapshot(db)))
