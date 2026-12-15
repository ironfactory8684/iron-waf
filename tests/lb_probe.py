"""Send one request to the WAF from inside the test network and print the result as JSON."""
import http.client
import json
import sys

host, path, headers = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
method, body = (sys.argv[4], sys.argv[5].encode()) if len(sys.argv) > 5 else ("GET", None)
conn = http.client.HTTPConnection("waf", 8080, timeout=10)
conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
conn.putheader("Host", host)
for name, value in headers.items():
    conn.putheader(name, value)
if body is not None:
    conn.putheader("Content-Length", str(len(body)))
conn.endheaders(body)
response = conn.getresponse()
print(json.dumps({"status": response.status, "location": response.getheader("Location"),
                  "body": response.read().decode(errors="replace")}))
