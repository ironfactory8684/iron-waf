"""Built-in, read-only WAF analysis skills. A selection controls both SQL/file reads and prompts."""
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from datetime import datetime, timedelta, timezone

KST = timezone(timedelta(hours=9))


@dataclass(frozen=True)
class Skill:
    name: str
    description: str
    instruction: str


CATALOG = {
    "integrity": Skill("규칙 구조 점검", "로컬 규칙 ID 중복, 실행 단계와 동작",
                       "중복 ID와 단계·동작을 확인한다. 단계가 명시되지 않은 경우 오류로 단정하지 않는다."),
    "exceptions": Skill("예외 범위 점검", "전체 규칙 제외와 특정 대상 제외 구분",
                        "전역 제외·중지 지시문, 조건부 규칙 전체 제외, 개별 대상 제외를 구분한다. "
                        "예외가 넓어 보이면 관련 ID와 정책 화면에서 확인할 사항을 제시한다."),
    "trend": Skill("탐지 추이 비교", "기간 전반과 후반의 탐지·차단 건수, 일별 추이",
                   "같은 길이의 전반과 후반을 비교한다. 기록이 없는 구간은 수집 상태를 먼저 확인한다. "
                   "기간 양끝의 부분 일자를 완전한 하루와 비교하지 않는다."),
    "hot_rules": Skill("주요 규칙 분석", "적중 요청 상위 20개 규칙의 탐지와 차단",
                       "규칙 ID별 적중 요청 수와 그중 차단된 수를 인용한다. 한 요청에 여러 규칙이 적중할 수 있어 "
                       "합계를 전체 탐지 수로 사용하거나 특정 규칙이 차단 원인이라고 단정하지 않는다."),
    "limits": Skill("속도 제한 분석", "로그인 경로와 시험 모드 건수, 둘의 교집합",
                    "로그인 경로와 시험 모드가 겹치는 건수를 구분한다. 시험 모드는 실제 차단으로 세지 않는다. "
                    "속도 제한 기록을 WAF 탐지 건수에 더하지 않는다."),
    "alerts": Skill("알림 이력 분석", "유형별 발생·복구 횟수와 마지막 기록 상태",
                    "기간 내 알림 유형별 발생·복구 횟수를 살피고 마지막 상태가 발생인 유형의 확인을 우선한다. "
                    "기간 중 변화가 없으면 현재 상태는 알 수 없다. 알림 이력만으로 원인을 단정하지 않는다."),
}
AVAILABLE = {
    "review": ("integrity", "exceptions", "hot_rules", "limits", "alerts"),
    "report": ("trend", "hot_rules", "limits", "alerts"),
}
DEFAULTS = {task: [key for key in keys if key != "alerts"] for task, keys in AVAILABLE.items()}
ALERT_TYPES = ("waf_down", "service_down", "pipeline", "spike", "leak", "limit_spike", "audit_full")


def validate(task, selected):
    if (not isinstance(selected, list) or not selected or len(selected) > len(AVAILABLE[task])
            or any(key not in AVAILABLE[task] for key in selected) or len(set(selected)) != len(selected)):
        raise ValueError("작업마다 사용할 수 있는 스킬을 하나 이상 선택하세요.")


def rule_summary(path):
    """Summarize local SecRule/SecAction directives. Never include patterns, field names or comments."""
    try:
        with Path(path).open(encoding="utf-8") as handle:
            source = handle.read(256 * 1024 + 1)
    except (OSError, UnicodeError):
        return {"unreadable": True}
    rules = []
    global_exclusions = 0
    for line in re.sub(r"\\\r?\n\s*", "", source).splitlines():
        if re.match(r"^\s*(?:SecRuleRemoveBy\w+\s|SecRuleEngine\s+Off\b)", line, re.I):
            global_exclusions += 1
        if not re.match(r"^\s*Sec(?:Rule|Action)\s", line, re.I):
            continue
        match = re.search(r'\bid:\s*([0-9]{1,10})\b', line, re.I)
        if not match:
            continue  # Includes chained conditions without their own ID.
        phase = re.search(r"\bphase:([1-5])\b", line)
        actions = re.findall(r'\b(deny|block|pass|drop|redirect|chain|nolog|log)\b(?=[,"])', line)
        targets = re.findall(r"ctl:ruleRemoveTargetById=([0-9]{1,10});", line, re.I)
        rules.append({"id": match[1], "phase": int(phase[1]) if phase else None,
                      "actions": sorted(set(actions)), "excluded_rule_ids": sorted(set(targets))[:20],
                      "target_count": len(targets), "removes_whole_rule": bool(re.search(
                          r"ctl:ruleRemoveBy|ctl:ruleEngine=Off", line, re.I))})
        if len(rules) > 100:
            break
    return {"rules": rules[:100], "global_exclusion_count": global_exclusions,
            "truncated": len(rules) > 100 or len(source) > 256 * 1024}


def local_rules(summary, selected, rules_file, custom_file):
    ids = Counter()
    for key, path in (("local_custom", custom_file), ("local_exclusions", rules_file)):
        source = rule_summary(path)
        summary[key] = source
        if "unreadable" in source:
            continue
        if "integrity" in selected:
            ids.update(rule["id"] for rule in source["rules"])
        else:
            source["rules"] = [
                {k: v for k, v in rule.items() if k not in ("phase", "actions")}
                for rule in source["rules"] if rule["target_count"] or rule["removes_whole_rule"]]
        if "exceptions" not in selected:
            del source["global_exclusion_count"]
            source["rules"] = [{k: rule[k] for k in ("id", "phase", "actions")} for rule in source["rules"]]
    if "integrity" in selected:
        summary["duplicate_local_ids"] = sorted(key for key, count in ids.items() if count > 1)


def top_rules(db, period):
    return [dict(r) for r in db.execute(
        "SELECT h.rule AS rule_id, COUNT(DISTINCT e.id) AS requests, "
        "COUNT(DISTINCT CASE WHEN e.blocked THEN e.id END) AS blocked "
        "FROM events e JOIN hits h ON h.event_id=e.id WHERE e.ts BETWEEN ? AND ? "
        "AND length(h.rule) BETWEEN 1 AND 10 AND h.rule NOT GLOB '*[^0-9]*' "
        "GROUP BY h.rule ORDER BY requests DESC, h.rule LIMIT 20", period) if re.fullmatch(r"[0-9]{1,10}", r[0])]


def alert_summary(db, period):
    # Never include free-text alert messages, which can contain paths and IPs.
    rows = db.execute(
        "SELECT kind, state, COUNT(*) OVER (PARTITION BY kind,state) AS n, "
        "ROW_NUMBER() OVER (PARTITION BY kind ORDER BY ts DESC,id DESC) AS recency "
        "FROM alerts WHERE ts BETWEEN ? AND ? AND state IN ('발생','복구')", period)
    counts = {}
    for kind, state, n, recency in rows:
        if kind in ALERT_TYPES:
            item = counts.setdefault(kind, {"opened": 0, "recovered": 0})
            item["opened" if state == "발생" else "recovered"] = n
            if recency == 1:
                item["last_state"] = state
    return counts


def snapshot(db, task, days, now, rules_file, custom_file, selected=None):
    """Always include a small common baseline. Omitted skills contribute no fields."""
    selected = DEFAULTS[task] if selected is None else selected
    validate(task, selected)
    period = (now - days * 86400, now)
    total, blocked, clients = db.execute(
        "SELECT COUNT(*), COALESCE(SUM(blocked),0), COUNT(DISTINCT ip) FROM events WHERE ts BETWEEN ? AND ?", period
    ).fetchone()
    engine = os.getenv("MODSEC_RULE_ENGINE", "DetectionOnly")
    summary = {"period_kst": [datetime.fromtimestamp(t, KST).isoformat() for t in period],
               "engine": engine if engine in ("On", "DetectionOnly", "Off") else "unknown",
               "detections": total, "blocked": blocked, "unique_clients": clients}
    if "limits" in selected:
        summary.update(dict(db.execute(
            "SELECT COUNT(*) AS rate_limit_events, COUNT(CASE WHEN auth=1 THEN 1 END) AS login_rate_limit_events, "
            "COUNT(CASE WHEN instr(result,'DRY_RUN')>0 THEN 1 END) AS dry_run_events, "
            "COUNT(CASE WHEN auth=1 AND instr(result,'DRY_RUN')>0 THEN 1 END) AS login_dry_run_events "
            "FROM limited WHERE ts BETWEEN ? AND ?", period).fetchone()))
    if "trend" in selected:
        summary["daily"] = [dict(r) for r in db.execute(
            "SELECT date(ts,'unixepoch','+9 hours') AS day, COUNT(*) AS detections, SUM(blocked) AS blocked "
            "FROM events WHERE ts BETWEEN ? AND ? GROUP BY day ORDER BY day", period)]
        midpoint = now - days * 43200
        early, denied = db.execute(
            "SELECT COUNT(*),COALESCE(SUM(blocked),0) FROM events WHERE ts>=? AND ts<?",
            (period[0], midpoint)).fetchone()
        summary["first_half"] = {"detections": early, "blocked": denied}
        summary["second_half"] = {"detections": total - early, "blocked": blocked - denied}
    if "hot_rules" in selected:
        summary["top_rules"] = top_rules(db, period)
    if "alerts" in selected:
        summary["alerts"] = alert_summary(db, period)
    if "integrity" in selected or "exceptions" in selected:
        local_rules(summary, selected, rules_file, custom_file)
    return json.dumps(summary, ensure_ascii=False, indent=2)
