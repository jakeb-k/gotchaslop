#!/bin/sh
set -eu

mkdir -p /srv/git
if [ ! -d /srv/git/vibe-saas-broken.git ]; then
  git init --bare -b main /srv/git/vibe-saas-broken.git
  git -C /srv/git/vibe-saas-broken.git symbolic-ref HEAD refs/heads/main
  git -C /srv/git/vibe-saas-broken.git config http.receivepack true
fi
chown -R nginx:nginx /srv/git

rm -f /run/fcgiwrap.socket
spawn-fcgi -s /run/fcgiwrap.socket -u nginx -g nginx -- /usr/bin/fcgiwrap
chmod 660 /run/fcgiwrap.socket

exec nginx -g 'daemon off;'
