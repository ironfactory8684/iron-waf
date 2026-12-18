"""Host-only exporter. Never accept rule text or paths from the UI."""
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "rules/reputation"


def run(service, *args):
    return subprocess.run(["docker","compose","exec","-T",service,*args], cwd=ROOT,
                          check=True, stdout=subprocess.PIPE, text=True, timeout=30).stdout


def reload_waf():
    run("waf", "nginx", "-t")
    run("waf", "nginx", "-s", "reload")


def render(state):
    mode = state["mode"]
    if mode not in ("off","observe","block"):
        raise ValueError("invalid mode")
    files = {key: "# Empty\n" for key in ("observe","block","except")}
    if mode != "off" and state["networks"]:
        if len(state["networks"]) > 40000 or len(state["exceptions"]) > 500:
            raise ValueError("oversized list")
        for key, rows in ((mode,state["networks"]), ("except",state["exceptions"])):
            if any(not isinstance(row, str) or "%" in row for row in rows):
                raise ValueError("invalid network")
            nets = [ipaddress.ip_network(row) for row in rows]
            if key != "except" and any(n.prefixlen < (8 if n.version == 4 else 16)
                                       or not n.is_global or n.is_multicast for n in nets):
                raise ValueError("invalid network")
            if rows:
                files[key] = "\n".join(map(str,nets))+"\n"
    return files


def switch(target):
    pending = DATA / ".pending"
    pending.unlink(missing_ok=True)
    pending.symlink_to(target)
    pending.replace(DATA / "current")


def apply(state):
    files = render(state)
    old = os.readlink(DATA / "current")
    if all((DATA/"current"/(key+".txt")).read_text() == value for key,value in files.items()):
        if state["applied"] != state["revision"] and old != "default":
            reload_waf()
        return
    new = Path(tempfile.mkdtemp(prefix="set-",dir=DATA))
    new.chmod(0o755)
    for key,value in files.items():
        path = new/(key+".txt")
        path.write_text(value)
        path.chmod(0o644)
    switch(new.name)
    try:
        reload_waf()
    except Exception:
        switch(old)
        shutil.rmtree(new)
        raise
    for path in DATA.glob("set-*"):
        if path != new and path.name != old:
            shutil.rmtree(path)


def main():
    with (DATA/".lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        command = ("admin","python","-B","/app/app.py","reputation-sync")
        state = json.loads(run(*command))
        apply(state)
        if state["revision"] != state["applied"]:
            run(*command,str(int(state["revision"])))


if __name__ == "__main__":
    main()
