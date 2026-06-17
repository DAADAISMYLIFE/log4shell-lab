#!/bin/bash
set -e
cd "$(dirname "$0")"

echo "=== 완전 초기화 시작 ==="

# 1. 컨테이너 + 볼륨 제거
docker compose down -v 2>/dev/null || true

# 2. 관련 이미지 제거
docker rmi log4shell-lab-log-collector 2>/dev/null || true

# 3. 남은 볼륨 명시적 제거
docker volume rm log4shell-lab_log-data 2>/dev/null || true

# 4. 빌드 캐시 제거
docker builder prune -f

# 5. 새로 빌드 & 실행
docker compose up --build -d

echo ""
echo "=== 완료 ==="
echo "대시보드: http://localhost:8081/dashboard"
echo "로그수신: curl -X POST http://localhost:8081/logs -H 'Content-Type: text/plain' -d '...'"
