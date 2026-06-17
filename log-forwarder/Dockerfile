FROM alpine:3.18
RUN apk add --no-cache curl
COPY forward.sh /forward.sh
RUN chmod +x /forward.sh
CMD ["/forward.sh"]
