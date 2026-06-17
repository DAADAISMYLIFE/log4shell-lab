#!/bin/bash
set -e

echo "[*] Log4Shell Lab 구축"

if ! command -v docker &> /dev/null; then
    echo "[1/3] Docker 설치 중..."
    curl -fsSL https://get.docker.com | sh
    systemctl start docker
    systemctl enable docker
else
    echo "[1/3] Docker 이미 설치됨"
fi

if ! command -v docker-compose &> /dev/null && ! docker compose version &> /dev/null; then
    echo "[2/3] docker-compose 설치 중..."
    curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
    chmod +x /usr/local/bin/docker-compose
else
    echo "[2/3] docker-compose 이미 설치됨"
fi

echo "[3/3] 빌드 & 실행..."
cd "$(dirname "$0")"

if docker compose version &> /dev/null; then
    docker compose up -d --build
else
    docker-compose up -d --build
fi

IP="$(hostname -I | awk '{print $1}')"
echo ""
echo "============================================"
echo " Log4Shell Lab 구축 완료!"
echo ""
echo " 대시보드: http://${IP}:8081/dashboard"
echo " 로그수신: POST http://${IP}:8081/logs"
echo " Log4j:   2.14.1 (CVE-2021-44228 취약)"
echo "============================================"
