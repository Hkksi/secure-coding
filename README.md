# Tiny Second-hand Shopping Platform

시큐어 코딩 과제용 중고거래 웹 애플리케이션입니다. 외부 패키지 없이 Python 표준 라이브러리만 사용하므로 GitHub에 업로드한 뒤 바로 실행할 수 있습니다.

## 주요 기능

- 회원가입, 로그인, 로그아웃, 마이페이지 소개/비밀번호 변경
- 상품 등록, 목록 조회, 상세 조회, 검색
- 전체 채팅 및 1대1 메시지
- 사용자 간 송금
- 사용자/상품 신고 및 3회 이상 신고 시 자동 차단
- 관리자 페이지에서 사용자/상품 차단 또는 해제

## 보안 구현

- PBKDF2-HMAC-SHA256 기반 비밀번호 해시 저장
- SQLite 파라미터 바인딩으로 SQL Injection 방지
- HTML 출력 이스케이프와 CSP 헤더로 XSS 위험 완화
- HttpOnly, SameSite 세션 쿠키와 서버 측 세션 저장
- POST 요청 CSRF 토큰 검증
- 입력 길이, 숫자 범위, 사용자명 문자 집합 검증
- 차단된 사용자와 상품의 주요 기능 접근 제한
- 송금 시 잔액, 대상 사용자, 자기 송금 검증

## 실행 방법

Python 3.10 이상이 설치된 환경에서 실행합니다.

```bash
python app.py
```

브라우저에서 아래 주소로 접속합니다.

```text
http://127.0.0.1:8000
```

초기 관리자 계정은 다음과 같습니다.

```text
ID: admin
Password: AdminPass123!
```

데이터베이스 파일은 기본적으로 `shopping.db`로 생성됩니다. 다른 경로를 사용하려면 `SHOP_DB` 환경 변수를 지정합니다.

```bash
SHOP_DB=/tmp/shopping.db python app.py
```

## 테스트

```bash
python -m unittest discover -s tests
```
