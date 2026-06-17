#!/bin/sh
# nginx access.log을 실시간으로 읽어 log-collector로 전달
LOG_FILE="/logs/access.log"
COLLECTOR_URL="http://log-collector:8080/logs"

echo "[forwarder] nginx 로그 감시 시작: $LOG_FILE → $COLLECTOR_URL"

# 로그 파일이 생길 때까지 대기
until [ -f "$LOG_FILE" ]; do
  echo "[forwarder] 로그 파일 대기 중..."
  sleep 2
done

# tail -F: 파일 교체(logrotate)에도 대응
tail -F "$LOG_FILE" | while IFS= read -r line; do
  # 빈 줄 무시
  [ -z "$line" ] && continue

  curl -s -o /dev/null \
    -X POST "$COLLECTOR_URL" \
    -H "Content-Type: text/plain" \
    --data-raw "$line"

  echo "[forwarder] → $line"
done
