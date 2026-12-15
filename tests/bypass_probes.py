"""Known WAF bypass classes, sent raw so the exact bytes reach the WAF. LOCAL test WAF in blocking mode only.

    python3 tests/bypass_probes.py <port>
Prints each status next to the secure outcome ("want"); exit 1 when any probe misses it.
Rerun after image or rule changes. Key cases are also asserted in tests/integration.py.
"""
import json, socket, sys
PORT = int(sys.argv[1])

def raw(data, timeout=10):
    s = socket.create_connection(("127.0.0.1", PORT), timeout=timeout)
    s.sendall(data)
    out = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk: break
            out += chunk
            if b"\r\n\r\n" in out: break
    except socket.timeout:
        pass
    s.close()
    line = out.split(b"\r\n", 1)[0].decode(errors="replace")
    return line.split(" ")[1] if " " in line else f"no-response({line[:30]})"

def req(method, path, body=b"", headers=None):
    h = {"Host": "localhost", "User-Agent": "Mozilla/5.0", "Accept": "*/*", "Connection": "close"}
    h.update(headers or {})
    if body and "Transfer-Encoding" not in h: h["Content-Length"] = str(len(body))
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
    return raw(head.encode() + body)

def multipart(disposition, ctype="application/pdf", content=b"%PDF-1.4"):
    b = b"--X\r\nContent-Disposition: form-data; name=\"files\"; " + disposition.encode() + b"\r\nContent-Type: " + ctype.encode() + b"\r\n\r\n" + content + b"\r\n--X--\r\n"
    return req("POST", "/api/file/v1/upload", b, {"Content-Type": "multipart/form-data; boundary=X"})

J = {"Content-Type": "application/json"}
xss = "<script>alert(1)</script>"
probes = [
    ("backslash admin path", "403/400", lambda: req("GET", "/api/program\\v1\\admin\\list")),
    ("%5C admin path", "403/400/404", lambda: req("GET", "/api/program%5Cv1%5Cadmin%5Clist")),
    ("filename*0 continuation", "403/400", lambda: multipart('filename="a.pdf"; filename*0="x."; filename*1="html"')),
    ("FILENAME* uppercase", "403/400", lambda: multipart("FILENAME*=UTF-8''x.html")),
    ("upload text/html part", "403", lambda: multipart('filename="x.html"', "text/html", b"<html><script>alert(1)</script></html>")),
    ("upload svg part", "403", lambda: multipart('filename="logo.svg"', "image/svg+xml", b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>")),
    ("upload .html name, pdf type", "403", lambda: multipart('filename="x.html"', "application/pdf", b"<script>alert(1)</script>")),
    ("normal pdf upload", "200", lambda: multipart('filename="plan.pdf"')),
    ("normal png upload", "200", lambda: multipart('filename="a.png"', "image/png", b"\x89PNG\r\n\x1a\n")),
    ("JSON \\u escaped XSS in editor field", "403", lambda: req("POST", "/api/program/v1/client/project", b'{"markupContent":"\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"}', J)),
    ("JSON 1500 args then XSS", "403/400", lambda: req("POST", "/api/x", json.dumps({**{f"k{i}": i for i in range(1500)}, "z": xss}).encode(), J)),
    ("JSON nesting depth 5000", "403/400", lambda: req("POST", "/api/x", b"[" * 5000 + b"]" * 5000, J)),
    ("text/plain body XSS", "403", lambda: req("POST", "/api/x", json.dumps({"q": xss}).encode(), {"Content-Type": "text/plain"})),
    ("no content-type body XSS", "403", lambda: req("POST", "/api/x", json.dumps({"q": xss}).encode())),
    ("json charset utf-7", "403", lambda: req("POST", "/api/x", b'{"q":"+ADw-script+AD4-"}', {"Content-Type": "application/json; charset=utf-7"})),
    ("json 2MB body XSS at end", "413/403/400", lambda: req("POST", "/api/x", json.dumps({"a": "x" * 2_000_000, "q": xss}).encode(), J)),
    ("chunked JSON XSS", "403", lambda: req("POST", "/api/x", b"%x\r\n%s\r\n0\r\n\r\n" % (len(json.dumps({"q": xss})), json.dumps({"q": xss}).encode()), {**J, "Transfer-Encoding": "chunked"})),
    ("CL+TE smuggling", "400", lambda: raw(b"POST /api/x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: localhost\r\n\r\n")),
    ("duplicate JSON key XSS", "403", lambda: req("POST", "/api/x", b'{"q":"safe","q":"' + xss.encode() + b'"}', J)),
    ("XSS in JSON key name", "403", lambda: req("POST", "/api/x", json.dumps({xss: 1}).encode(), J)),
    ("HPP query XSS split", "403", lambda: req("GET", "/search?q=%3Cscript%3E&q=alert(1)%3C/script%3E")),
    ("method override header", "403/200", lambda: req("POST", "/api/program/v1/client/list", b"{}", {**J, "X-HTTP-Method-Override": "DELETE"})),
]
missed = 0
for name, want, fn in probes:
    try: got = fn()
    except Exception as e: got = f"error {type(e).__name__}"
    ok = got in want.split("/")
    missed += not ok
    print(f"{'OK  ' if ok else 'MISS'} {got:<14} want {want:<12} {name}", flush=True)
print(f"\n{len(probes) - missed}/{len(probes)} probes got the secure outcome")
sys.exit(1 if missed else 0)
