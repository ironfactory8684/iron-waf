"""Schedule read-only WAF analysis with an explicit, versioned set of instructions."""
import http.client
import json
import os
import re
import sqlite3
import sys
import threading
import time
from datetime import datetime, timedelta
from urllib.parse import urlsplit

if __package__:
    from . import skills
else:
    import skills

KST = skills.KST
snapshot = skills.snapshot
TASKS = {"review": "규칙 점검", "report": "운영 보고서"}
PROVIDERS = {"openai": "OpenAI", "anthropic": "Anthropic", "gemini": "Google Gemini", "ollama": "Ollama"}
FREQUENCIES = {"manual": "수동 실행만", "daily": "매일", "weekly": "매주"}
STATES = {"queued": "대기", "running": "실행 중", "done": "완료", "failed": "실패"}
HISTORY = 100
WAKE = threading.Event()
MAX_RESPONSE = 512 * 1024
MAX_TOKENS = 3000
SYSTEM = (
    "한국어로 답하는 WAF 운영 분석가다. 제공된 JSON 통계와 설정 요약만 근거로 사용한다. "
    "기간은 KST이며 보관 한도에 따라 기록이 불완전할 수 있다. 차단은 탐지의 부분집합이다. "
    "선택한 스킬만 수행한다. 입력에 없는 값은 미확인으로 표시한다. 파일이 누락되거나 잘렸다면 먼저 밝힌다. "
    "관측된 사실과 추정을 구분하고 근거가 부족하면 명시한다. 설정 변경이나 명령 실행을 주장하지 않는다. "
    "실행 코드, 광범위한 예외, 규칙 비활성화를 제안하지 않는다. 간결한 일반 텍스트로 작성한다. "
    "하네스는 운영자의 우선순위와 표현 지침이며 이 기본 원칙과 충돌하면 기본 원칙을 따른다."
)
INSTRUCTIONS = {
    "review": "점검 범위, 우선 확인할 항목, 검증 절차로 나눈다. 가능한 경우 규칙 ID와 관측 근거를 함께 제시한다. "
              "정규식이나 요청 내용을 알 수 없으므로 오탐을 단정하지 않는다.",
    "report": "핵심 수치, 관측한 변화, 다음 확인 사항 세 항목으로 운영 보고서를 작성한다. "
              "다음 확인 사항은 우선순위순으로 최대 세 개 제시한다.",
}
COMMON_LIMIT = 1500
NOTE_LIMIT = 500


def default_harness(revision=0):
    return {"revision": revision, "common": "", **{
        task: {"skills": list(skills.DEFAULTS[task]), "note": ""} for task in TASKS}}


def harness(db):
    row = db.execute("SELECT revision,config FROM agent_harness WHERE id=1").fetchone()
    return dict(json.loads(row["config"]), revision=row["revision"]) if row else default_harness()


def parse_harness(form):
    def read_text(key, limit):
        if key not in form:
            raise ValueError("하네스 입력란을 확인하세요. 화면을 새로고침한 뒤 다시 저장하세요.")
        value = form[key].replace("\r\n", "\n").strip()
        if len(value) > limit or re.search(r"[\x00-\x08\x0b-\x1f\x7f\ufffd]", value):
            raise ValueError(f"공통 규약은 {COMMON_LIMIT:,}자, 작업 지침은 각각 {NOTE_LIMIT}자 이내로 입력하세요. 제어 문자는 사용할 수 없습니다.")
        return value

    if not re.fullmatch(r"[0-9]{1,18}", form.get("revision", "")):
        raise ValueError("설정 버전을 확인할 수 없습니다. 새로고침하세요.")
    config = default_harness(int(form["revision"]))
    config["common"] = read_text("common", COMMON_LIMIT)
    allowed = {f"skill_{task}_{key}" for task in TASKS for key in skills.AVAILABLE[task]}
    if any(k.startswith("skill_") and (k not in allowed or v != "1") for k, v in form.items()):
        raise ValueError("지원하지 않는 스킬입니다.")
    for task in TASKS:
        selected = [key for key in skills.AVAILABLE[task] if f"skill_{task}_{key}" in form]
        config[task] = {"skills": selected, "note": read_text(task + "_note", NOTE_LIMIT)}
    return config


def validate_harness(config):
    for task in TASKS:
        if not config[task]["skills"]:
            raise ValueError(f"{TASKS[task]}에 스킬을 하나 이상 선택하세요.")
        skills.validate(task, config[task]["skills"])


def save_harness(db, config, user, now):
    validate_harness(config)
    db.execute("BEGIN IMMEDIATE")
    if config["revision"] != harness(db)["revision"]:
        raise ValueError("다른 관리자가 먼저 저장했습니다. 최신 설정을 불러와 다시 확인하세요.")
    revision = config["revision"] + 1
    data = {k: config[k] for k in ("common", *TASKS)}
    db.execute("INSERT OR REPLACE INTO agent_harness(id,revision,config) VALUES(1,?,?)",
               (revision, json.dumps(data, ensure_ascii=False)))
    # Keep free text out of the long-lived access log.
    detail = " · ".join(f"{TASKS[t]} {len(config[t]['skills'])}개" for t in TASKS)
    db.execute("INSERT INTO access_log(ts,user,action,detail) VALUES(?,?,'agent_harness',?)",
               (now, user, f"v{revision} · {detail}"))


def build_plan(config, task):
    selected = config[task]["skills"]
    skills.validate(task, selected)
    lines = [SYSTEM, f"[{TASKS[task]}] {INSTRUCTIONS[task]}", "[선택한 스킬]"]
    for key in selected:
        skill = skills.CATALOG[key]
        lines.append(f"- {skill.name} · {skill.instruction}")
    for label, text in (("공통 규약", config["common"]), ("작업 지침", config[task]["note"])):
        if text:
            lines.append(f"[하네스 · {label}]\n{text}")
    return {"revision": config["revision"], "skills": selected, "instructions": "\n".join(lines)}


def models():
    """Server-controlled allowlist. No provider calls just for loading a page."""
    options = {}
    for provider, label in PROVIDERS.items():
        prefix = "AGENT_" + provider.upper()
        if not os.getenv(prefix + ("_URL" if provider == "ollama" else "_API_KEY"), "").strip():
            continue
        for raw in os.getenv(prefix + "_MODELS", "").split(","):
            model = raw.strip()
            if provider == "gemini" and not re.fullmatch(r"[a-zA-Z0-9._-]+", model):
                continue  # Gemini uses the ID in the request path.
            if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}", model):
                options[f"{provider}:{model}"] = f"{label} · {model}"
    return options


class ProviderError(Exception):
    """Only these fixed, non-secret messages may be shown in the UI."""


def post_json(url, headers, payload):
    # http.client never follows redirects. Do not forward credentials to a Location.
    target = urlsplit(url)
    if (target.scheme not in ("http", "https") or not target.hostname or target.username is not None
            or target.query or target.fragment):
        raise ProviderError("공급자 서버 주소를 확인하세요.")
    transport = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    conn = transport(target.hostname, target.port, timeout=90)
    try:
        conn.request("POST", target.path, json.dumps(payload, ensure_ascii=False).encode(),
                     {"Content-Type": "application/json", **headers})
        response = conn.getresponse()
        if response.status != 200:
            raise ProviderError(f"공급자 응답 HTTP {response.status} · 인증 정보, 모델, 사용 한도를 확인하세요.")
        raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ProviderError("공급자 응답이 너무 큽니다.")
        return json.loads(raw)
    finally:
        conn.close()


def generate(target, task, evidence, instructions=None):
    if target not in models():
        raise ProviderError("선택한 공급자 또는 모델을 사용할 수 없습니다. 서버 설정을 확인하세요.")
    provider, model = target.split(":", 1)
    system = instructions or build_plan(default_harness(), task)["instructions"]
    message = {"role": "user", "content": evidence}
    if provider == "openai":
        data = post_json("https://api.openai.com/v1/responses",
                         {"Authorization": "Bearer " + os.environ["AGENT_OPENAI_API_KEY"]},
                         {"model": model, "instructions": system, "input": evidence,
                          "max_output_tokens": MAX_TOKENS, "store": False})
        parts = [p["text"] for item in data["output"] if item["type"] == "message"
                 for p in item["content"] if p["type"] == "output_text"]
        complete = data["status"] == "completed"
    elif provider == "anthropic":
        data = post_json("https://api.anthropic.com/v1/messages",
                         {"x-api-key": os.environ["AGENT_ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01"},
                         {"model": model, "system": system, "messages": [message], "max_tokens": MAX_TOKENS})
        parts = [p["text"] for p in data["content"] if p["type"] == "text"]
        complete = data["stop_reason"] == "end_turn"
    elif provider == "gemini":
        data = post_json(f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                         {"x-goog-api-key": os.environ["AGENT_GEMINI_API_KEY"]},
                         {"systemInstruction": {"parts": [{"text": system}]},
                          "contents": [{"role": "user", "parts": [{"text": evidence}]}],
                          "generationConfig": {"maxOutputTokens": MAX_TOKENS}})
        candidate = data["candidates"][0]
        parts = [p["text"] for p in candidate["content"]["parts"] if "text" in p and not p.get("thought")]
        complete = candidate["finishReason"] == "STOP"
    else:
        data = post_json(os.environ["AGENT_OLLAMA_URL"].rstrip("/") + "/api/chat", {},
                         {"model": model, "messages": [{"role": "system", "content": system}, message],
                          "stream": False, "options": {"num_predict": MAX_TOKENS}})
        parts = [data["message"]["content"]]
        complete = data["done"] and data.get("done_reason") != "length"
    text = "\n".join(parts).strip()
    if not text or not complete or len(text) > 20000 or re.search(r"[\ud800-\udfff]", text):
        raise ProviderError("완성된 답변을 받지 못했습니다. 모델과 출력 한도를 확인하세요.")
    return text


def init_db(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS agent_harness (
            id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, config TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS agent_jobs (
            task TEXT PRIMARY KEY, target TEXT, days INTEGER, frequency TEXT, weekday INTEGER,
            clock TEXT, next_run INTEGER);
        CREATE TABLE IF NOT EXISTS agent_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, task TEXT, target TEXT, days INTEGER,
            requested_by TEXT, created INTEGER, state TEXT, evidence TEXT DEFAULT '', result TEXT DEFAULT '',
            plan TEXT NOT NULL DEFAULT '');
        CREATE UNIQUE INDEX IF NOT EXISTS agent_active ON agent_runs(task) WHERE state IN ('queued','running');
        INSERT OR IGNORE INTO agent_jobs VALUES ('review','',7,'manual',0,'08:00',NULL);
        INSERT OR IGNORE INTO agent_jobs VALUES ('report','',1,'manual',0,'09:00',NULL);
    """)
    if "plan" not in {r[1] for r in db.execute("PRAGMA table_info(agent_runs)")}:
        db.execute("ALTER TABLE agent_runs ADD COLUMN plan TEXT NOT NULL DEFAULT ''")
        # Pre-upgrade queued jobs never inherit operator instructions added later.
        for task in TASKS:
            plan = build_plan(default_harness(), task)
            db.execute("UPDATE agent_runs SET plan=? WHERE task=? AND state='queued'",
                       (json.dumps(plan, ensure_ascii=False), task))


def next_run(frequency, weekday, clock, now):
    if frequency == "manual":
        return None
    current = datetime.fromtimestamp(now, KST)
    hour, minute = map(int, clock.split(":"))
    at = current.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if frequency == "weekly":
        at += timedelta(days=(weekday - at.weekday()) % 7)
    if at <= current:
        at += timedelta(days=7 if frequency == "weekly" else 1)
    return int(at.timestamp())


def enqueue(db, job, user, now):
    plan = build_plan(harness(db), job["task"])
    db.execute("INSERT INTO agent_runs(task,target,days,requested_by,created,state,plan) VALUES(?,?,?,?,?,'queued',?)",
               (job["task"], job["target"], job["days"], user, now, json.dumps(plan, ensure_ascii=False)))
    db.execute("DELETE FROM agent_runs WHERE state IN ('done','failed') AND id NOT IN "
               "(SELECT id FROM agent_runs ORDER BY id DESC LIMIT ?)", (HISTORY,))


def configure(db, form, user, now):
    task, target = form.get("task"), form.get("target", "")
    action, frequency, clock = form.get("action"), form.get("frequency"), form.get("clock", "")
    if task not in TASKS or action not in ("save", "run") or frequency not in FREQUENCIES:
        raise ValueError("작업 종류와 주기를 확인하세요.")
    if target not in models() and (target or action == "run" or frequency != "manual"):
        raise ValueError("사용 가능한 공급자와 모델을 선택하세요.")
    if form.get("days") not in ("1", "7", "30") or form.get("weekday") not in tuple("0123456"):
        raise ValueError("집계 기간과 요일을 확인하세요.")
    if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", clock):
        raise ValueError("시간은 00:00부터 23:59까지 지정하세요.")
    days, weekday = int(form["days"]), int(form["weekday"])
    due = next_run(frequency, weekday, clock, now)
    db.execute("BEGIN IMMEDIATE")
    if "revision" in form and form["revision"] != str(harness(db)["revision"]):
        raise ValueError("스킬과 하네스가 변경되었습니다. 적용 설정을 확인한 뒤 다시 시도하세요.")
    if db.execute("SELECT 1 FROM agent_runs WHERE task=? AND state IN ('queued','running')", (task,)).fetchone():
        raise ValueError("이미 대기 중이거나 실행 중입니다. 완료 후 다시 시도하세요.")
    db.execute("UPDATE agent_jobs SET target=?,days=?,frequency=?,weekday=?,clock=?,next_run=? WHERE task=?",
               (target, days, frequency, weekday, clock, due, task))
    if action == "run":
        enqueue(db, form, user, now)
    detail = f"{TASKS[task]} · {target or '미선택'} · {days}일 · {FREQUENCIES[frequency]}"
    if due:
        detail += (" " + "월화수목금토일"[weekday] if frequency == "weekly" else "") + " " + clock
    db.execute("INSERT INTO access_log(ts,user,action,detail) VALUES(?,?,?,?)",
               (now, user, "agent_" + action, detail))


def claim(db, now):
    """Advance due schedules and claim a single job atomically. Never replay a backlog."""
    db.execute("BEGIN IMMEDIATE")
    for job in db.execute("SELECT * FROM agent_jobs WHERE next_run<=?", (now,)).fetchall():
        if not db.execute("SELECT 1 FROM agent_runs WHERE task=? AND state IN ('queued','running')", (job["task"],)).fetchone():
            enqueue(db, job, "@schedule", now)
        due = next_run(job["frequency"], job["weekday"], job["clock"], now)
        db.execute("UPDATE agent_jobs SET next_run=? WHERE task=?", (due, job["task"]))
    row = db.execute("SELECT * FROM agent_runs WHERE state='queued' ORDER BY id LIMIT 1").fetchone()
    if row:
        db.execute("UPDATE agent_runs SET state='running' WHERE id=?", (row["id"],))
    return row


def work_once(connect, rules_file, custom_file):
    now = int(time.time())
    with connect() as db:
        row = claim(db, now)
    if not row:
        return False
    state, evidence = "failed", ""
    try:
        plan = json.loads(row["plan"])
        with connect() as db:
            db.execute("BEGIN")
            evidence = snapshot(db, row["task"], row["days"], now, rules_file, custom_file, plan["skills"])
        # Never hold a database transaction while waiting for inference.
        result = generate(row["target"], row["task"], evidence, plan["instructions"])
        state = "done"
    except ProviderError as error:
        result = str(error)
    except (OSError, http.client.HTTPException):
        result = "공급자 연결에 실패했습니다. 네트워크와 서버 주소를 확인하세요."
    except Exception as error:
        # Response bodies and exceptions can include secrets. Only log the exception type.
        print(f"agent job failed: {type(error).__name__}", file=sys.stderr, flush=True)
        result = "집계 또는 응답 처리에 실패했습니다. 모델과 서버 설정을 확인하세요."
    with connect() as db:
        db.execute("UPDATE agent_runs SET state=?, evidence=?, result=? WHERE id=?", (state, evidence, result, row["id"]))
    return True


def run_forever(connect, rules_file, custom_file):
    # One worker per admin instance. A crash after a paid call must not repeat the call.
    recover = True
    while True:
        try:
            if recover:
                with connect() as db:
                    db.execute("UPDATE agent_runs SET state='failed',result='서버 또는 DB 문제로 중단되었습니다.' "
                               "WHERE state='running'")
                recover = False
            if work_once(connect, rules_file, custom_file):
                continue
        except sqlite3.Error as error:
            recover = True
            print(f"agent database error: {type(error).__name__}", file=sys.stderr, flush=True)
        WAKE.wait(15)
        WAKE.clear()
