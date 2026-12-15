#!/usr/bin/env python3
"""Summarize request latency from WAF access log lines on stdin.

    docker compose -f compose.yaml -f compose.lb.yaml logs --no-log-prefix --since 1h waf | python3 scripts/latency_report.py

"WAF 처리" is request time minus the frontend's response time: Nginx and ModSecurity work, plus the time the
client takes to upload its body, so it is an upper bound on what the WAF adds.
"""
import json
import re
import sys


def percentile(values, q):
    return values[min(int(q * len(values)), len(values) - 1)] * 1000 if values else 0.0


def summarize(lines):
    total, overhead = [], []
    for line in lines:
        start = line.find('{"time"')
        try:
            record = json.loads(line[start:]) if start >= 0 else {}
        except ValueError:
            continue
        if "duration" not in record:
            continue  # Rate-limit and other JSON lines.
        duration = float(record["duration"])
        total.append(duration)
        upstream = re.findall(r"\d+\.\d+", str(record.get("upstream", "")))
        if upstream:
            overhead.append(max(duration - sum(map(float, upstream)), 0.0))
    return sorted(total), sorted(overhead)


def main():
    total, overhead = summarize(sys.stdin)
    print(f"요청 {len(total):,}건 (원본까지 간 요청 {len(overhead):,}건)")
    for label, values in (("전체 응답", total), ("WAF 처리", overhead)):
        print(f"{label}: p50 {percentile(values, 0.5):.1f}ms, p95 {percentile(values, 0.95):.1f}ms, "
              f"p99 {percentile(values, 0.99):.1f}ms, 최대 {percentile(values, 1):.1f}ms")


if __name__ == "__main__":
    main()
