FROM nginx:1.24-alpine
# stdout 심볼릭 링크 제거 후 실제 파일로 로깅
RUN rm -f /var/log/nginx/access.log /var/log/nginx/error.log
CMD ["nginx", "-g", "daemon off;"]
