FROM alpine:3.21

RUN apk add --no-cache git git-daemon fcgiwrap spawn-fcgi nginx wget \
    && mkdir -p /srv/git /run/nginx

COPY nginx.conf /etc/nginx/http.d/default.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
