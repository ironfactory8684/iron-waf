#!/usr/bin/env python3
"""Send typical web-app normal requests to a WAF and report which ones are blocked.

Synthetic data only. Point it at a local or test WAF, never at production:
    python3 tests/benign_requests.py http://localhost:18083 [Host]
Admin samples need the sender's IP in rules/admin-ips.txt, otherwise rule 10110 blocks them.
Exit code 1 when any normal request is blocked, so it can gate rule changes.
"""
import http.client
import json
import sys
import uuid
from urllib.parse import quote, urlencode, urlsplit

from editor_corpus import AI_SECURITY_QUESTION, EDITOR_HTML, NEWSLETTER_HTML

MARKDOWN = ("## 기술 소개\n\nNode.js와 MySQL 기반 SaaS입니다.\n\n```sql\nSELECT name, email FROM members WHERE id = 1;\n```\n\n"
            "- JavaScript, TypeScript\n- 문의: 담당자 이메일")
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMiLCJyb2xlIjoibWVtYmVyIn0.c2lnbmF0dXJl"


def form(boundary, filename, content_type, data):
    return (f'--{boundary}\r\nContent-Disposition: form-data; name="files"; filename="{filename}"\r\n'
            f'Content-Type: {content_type}\r\n\r\n').encode() + data + f'\r\n--{boundary}--\r\n'.encode()


def cases():
    js = {"Content-Type": "application/json"}
    boundary = "----waf" + uuid.uuid4().hex
    pdf = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF"
    return [
        ("일반", "한글 검색", "GET", "/api/program/v1/client/list?" + urlencode({"keyword": "스타트업 투자 유치", "page": 1}), None, {}),
        ("일반", "특수문자 검색", "GET", "/api/program/v1/client/list?" + urlencode({"keyword": "C++ & AI/ML"}), None, {}),
        ("일반", "한글 경로", "GET", "/partners/" + quote("예시-회사"), None, {}),
        ("일반", "로그인(특수문자 비밀번호)", "POST", "/api/auth/v1/client/login",
         json.dumps({"email": "member@example.test", "password": "P@ss'w0rd!#2026"}), js),
        ("일반", "회사명 아포스트로피", "PATCH", "/api/member/v1/client/company",
         json.dumps({"name": "O'Reilly & Partners", "homepage": "https://example.test/?utm_source=a&utm_medium=b"}, ensure_ascii=False), js),
        ("일반", "협약 신청 JSON", "POST", "/api/agreement/v1/client/apply",
         json.dumps({"programId": 12, "members": [{"name": "홍길동", "role": "대표"}], "period": {"from": "2026-12-01", "to": "2027-05-31"},
                     "memo": "확인했습니다 -- 감사합니다 :)"}, ensure_ascii=False), js),
        ("일반", "인증 헤더·쿠키", "GET", "/api/member/v1/client/me", None,
         {"Authorization": f"Bearer {JWT}", "Cookie": f"waf_access={JWT}; waf_lang=ko"}),
        ("일반", "기술 스택 문구", "PATCH", "/api/startup/v1/client/profile",
         json.dumps({"techStack": "JavaScript, TypeScript, Python, MySQL", "intro": "select 기능과 update 알림을 제공합니다"}, ensure_ascii=False), js),
        ("일반", "PDF 업로드", "POST", "/api/file/v1/client/upload",
         form(boundary, "사업계획서(최종).pdf", "application/pdf", pdf), {"Content-Type": f"multipart/form-data; boundary={boundary}"}),
        ("에디터", "관리자 공지(Tiptap 이미지·유튜브·동영상·표)", "POST", "/api/notice/v1/admin/notice",
         json.dumps({"title": "공지", "content": EDITOR_HTML}, ensure_ascii=False), js),
        ("에디터", "관리자 뉴스레터(인라인 스타일)", "POST", "/api/newsletter/v1/admin/newsletter",
         json.dumps({"title": "11월 뉴스레터", "content": NEWSLETTER_HTML}, ensure_ascii=False), js),
        ("에디터", "회원 프로그램 등록(Tiptap)", "POST", "/api/program/v1/client/project",
         json.dumps({"programName": "협업 프로그램", "markupContent": EDITOR_HTML}, ensure_ascii=False), js),
        ("에디터", "마크다운 SQL 코드", "POST", "/api/program/v1/client/event",
         json.dumps({"programName": "기술 소개", "markupContent": MARKDOWN}, ensure_ascii=False), js),
        ("AI", "보안 관련 질문", "POST", "/api/assistant/v1/client/chatbot/messages",
         json.dumps({"chatSessionId": "s1", "message": AI_SECURITY_QUESTION}, ensure_ascii=False), js),
        ("AI", "일반 질문", "POST", "/api/assistant/v1/client/chatbot/conversations",
         json.dumps({"message": "우리 회사에 맞는 협업 프로그램을 추천해 주세요. 업종은 핀테크입니다."}, ensure_ascii=False), js),
    ]


def main():
    target = urlsplit(sys.argv[1])
    host = sys.argv[2] if len(sys.argv) > 2 else target.netloc
    blocked = 0
    print(f"{'결과':<4} {'분류':<4} 요청")
    for index, (group, name, method, path, body, headers) in enumerate(cases(), 1):
        conn = http.client.HTTPConnection(target.hostname, target.port or 80, timeout=10)
        payload = body.encode() if isinstance(body, str) else body
        conn.request(method, path, body=payload, headers={"Host": host, "User-Agent": "Mozilla/5.0 Benign/1.0",
                                                           "Accept": "application/json, text/plain, */*",
                                                           "Accept-Language": "ko-KR,ko;q=0.9", "X-Test-ID": f"benign-{index}", **headers})
        status = conn.getresponse().status
        conn.close()
        blocked += status == 403
        print(f"{'차단' if status == 403 else '통과':<4} {group:<4} {name} ({status})")
    print(f"\n정상 요청 {len(cases())}건 중 차단 {blocked}건")
    sys.exit(1 if blocked else 0)


if __name__ == "__main__":
    main()
