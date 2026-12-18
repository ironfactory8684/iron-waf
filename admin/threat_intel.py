"""Reusable SQLite feed store. Callers supply a transactional connection factory."""
import ipaddress
import json
import time
import urllib.request

DAY = 86400
LIMIT = 2_000_000


def init(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS ti_source(
        name TEXT PRIMARY KEY, mode TEXT DEFAULT 'off', due INTEGER DEFAULT 0,
        error TEXT DEFAULT '', revision INTEGER DEFAULT 0, applied INTEGER DEFAULT 0, changed INTEGER DEFAULT 0);
    INSERT OR IGNORE INTO ti_source(name) VALUES('spamhaus');
    CREATE TABLE IF NOT EXISTS ti_versions(
        source TEXT, stamp INTEGER, metadata TEXT, networks TEXT, PRIMARY KEY(source,stamp));
    CREATE TABLE IF NOT EXISTS ti_exceptions(source TEXT, network TEXT, PRIMARY KEY(source,network));
    """)


def parse(raw, family):
    if len(raw) > LIMIT:
        raise ValueError("목록 크기 초과")
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    if not rows or len(rows) > 20001 or not all(isinstance(r, dict) for r in rows):
        raise ValueError("잘못된 목록")
    meta = rows.pop()
    if (meta.get("type") != "metadata" or not meta.get("copyright") or
            not isinstance(meta.get("timestamp"), int) or not 0 < meta["timestamp"] <= time.time() + 86400
            or meta.get("records") != len(rows)
            or len(rows) < (100 if family == 4 else 10)):
        raise ValueError("메타데이터 또는 레코드 수 오류")
    nets = set()
    for row in rows:
        cidr = row.get("cidr")
        if not isinstance(cidr, str) or "%" in cidr or "/" not in cidr:
            raise ValueError("CIDR 형식 오류")
        net = ipaddress.ip_network(cidr)
        if (net.version != family or not net.is_global or net.is_multicast
                or net.prefixlen < (8 if family == 4 else 16)):
            raise ValueError("허용되지 않는 대역")
        nets.add(str(net))
    if len(nets) < (100 if family == 4 else 10):
        raise ValueError("고유 대역 부족")
    return sorted(nets), meta


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def spamhaus():
    networks, metadata = [], []
    for family in (4, 6):
        url = f"https://www.spamhaus.org/drop/drop_v{family}.json"
        with urllib.request.build_opener(NoRedirect()).open(url, timeout=20) as response:
            if response.url != url:
                raise ValueError("피드 주소 변경")
            nets, meta = parse(response.read(LIMIT + 1), family)
        networks.extend(nets)
        metadata.append(meta)
    return networks, metadata


PROVIDERS = {"spamhaus": spamhaus}


def snapshot(db, source="spamhaus"):
    state = dict(db.execute("SELECT * FROM ti_source WHERE name=?", (source,)).fetchone())
    versions = db.execute("SELECT * FROM ti_versions WHERE source=? ORDER BY stamp DESC", (source,)).fetchall()
    state.update(stamp=0, networks=[], metadata=[], previous=0)
    if versions:
        state.update(stamp=versions[0]["stamp"], networks=json.loads(versions[0]["networks"]),
                     metadata=json.loads(versions[0]["metadata"]),
                     previous=versions[1]["stamp"] if len(versions) > 1 else 0)
    state["exceptions"] = [r[0] for r in db.execute(
        "SELECT network FROM ti_exceptions WHERE source=? ORDER BY network", (source,))]
    return state


def refresh(connect, source="spamhaus"):
    now = int(time.time())
    with connect() as db:
        if not db.execute("UPDATE ti_source SET due=? WHERE name=? AND mode!='off' AND due<=?",
                          (now + DAY, source, now)).rowcount:
            return
    try:
        nets, meta = PROVIDERS[source]()
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            old = snapshot(db, source)
            if old["mode"] == "off":
                return
            for i, separator in enumerate((".", ":")):
                before = {n for n in old["networks"] if separator in n}
                after = {n for n in nets if separator in n}
                if before and (len(before ^ after) > len(before)*0.5 or
                               meta[i]["timestamp"] < old["metadata"][i]["timestamp"]):
                    raise ValueError("목록 급변 또는 이전 데이터")
            db.execute("INSERT INTO ti_versions VALUES(?,?,?,?)",
                       (source, now, json.dumps(meta), json.dumps(nets)))
            db.execute("DELETE FROM ti_versions WHERE source=? AND stamp<?", (source, old["stamp"]))
            db.execute("UPDATE ti_source SET error='',revision=revision+1,changed=? WHERE name=?", (now, source))
    except Exception as exc:
        with connect() as db:
            db.execute("UPDATE ti_source SET error=? WHERE name=?", (str(exc)[:180] or type(exc).__name__, source))


def lookup(state, query):
    target = ipaddress.ip_network(query, strict=False)
    return {key: [n for n in state[key] if target.overlaps(ipaddress.ip_network(n))]
            for key in ("networks", "exceptions")}
