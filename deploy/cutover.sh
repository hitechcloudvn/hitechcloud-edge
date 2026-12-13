#!/bin/bash
# hitechcloud-edge cutover: nginx -> edge on 80/443 with automatic rollback.
# Usage: cutover.sh <worktree-dir>   |   cutover.sh --rollback
set -uo pipefail
B=/root/hitechcloud-backups/edge-cutover-$(date +%Y%m%d)
SCRIPTS="/usr/local/sbin/hb-admin-allow-sync /usr/local/sbin/hb-admin-temp-close /usr/local/sbin/wildcard-cert"
log(){ echo "[$(date +%T)] $*"; }

rollback() {
  log "ROLLBACK: stop edge, start nginx, restore scripts"
  systemctl stop hitechcloud-edge 2>/dev/null
  for f in $SCRIPTS; do [ -f "$B/$(basename $f)" ] && cp -a "$B/$(basename $f)" "$f"; done
  # edge-only variables nginx does not know
  sed -i 's/\$edge_request_masked/$request/g' /etc/nginx/nginx.conf
  systemctl enable nginx >/dev/null 2>&1; systemctl start nginx
  systemctl disable hitechcloud-edge >/dev/null 2>&1
  systemctl is-active nginx
}
[ "${1:-}" = "--rollback" ] && { rollback; exit; }

H=$(date +%H%M); if [ "$H" -ge 2355 ] || [ "$H" -le 0010 ]; then echo "không cắt quanh 00:00"; exit 1; fi
W=${1:?worktree dir}
mkdir -p "$B"
for f in $SCRIPTS /etc/logrotate.d/nginx; do cp -a "$f" "$B/"; done
systemctl is-enabled nginx > "$B/nginx.enabled" 2>&1
install -m 755 "$W/target/release/hitechcloud-edge" /usr/local/sbin/hitechcloud-edge
install -m 755 "$W/deploy/hitechcloud-edge-reload" /usr/local/sbin/hitechcloud-edge-reload
install -m 644 "$W/deploy/hitechcloud-edge.service" /etc/systemd/system/hitechcloud-edge.service
mkdir -p /var/log/hitechcloud-edge /var/cache/hitechcloud-edge /var/cache/modsecurity
systemctl daemon-reload
# scripts: nginx -t / reload nginx -> edge
sed -i 's#\["nginx", "-t"\]#["/usr/local/sbin/hitechcloud-edge", "-t", "-c", "/etc/nginx/nginx.conf"]#; s#\["systemctl", "reload", "nginx"\]#["systemctl", "reload", "hitechcloud-edge"]#' /usr/local/sbin/hb-admin-allow-sync
sed -i 's#^nginx -t && systemctl reload nginx#/usr/local/sbin/hitechcloud-edge -t -c /etc/nginx/nginx.conf \&\& systemctl reload hitechcloud-edge#' /usr/local/sbin/hb-admin-temp-close
sed -i 's#^\(\s*\)if nginx -t >>"\$LOG" 2>&1; then#\1if /usr/local/sbin/hitechcloud-edge -t -c /etc/nginx/nginx.conf >>"$LOG" 2>\&1; then#; s#systemctl reload nginx#systemctl reload hitechcloud-edge#g' /usr/local/sbin/wildcard-cert
/usr/local/sbin/hitechcloud-edge -t -c /etc/nginx/nginx.conf || { log "config test failed"; rollback; exit 1; }

log "switch: stop nginx, start edge"
systemctl stop nginx
systemctl start hitechcloud-edge || { log "edge failed to start"; rollback; exit 1; }
sleep 2
fail=0
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/142.0 Safari/537.36"
for h in hitechcloud.vn my.hitechcloud.vn iam.hitechcloud.vn careers.hitechcloud.vn pay.hitechcloud.vn photuegroup.vn solutions.hitechcloud.vn legal.hitechcloud.vn; do
  c=$(curl -sk -o /dev/null -m 15 -A "$UA" -w "%{http_code}" --resolve $h:443:127.0.0.1 https://$h/)
  log "check $h -> $c"; case "$c" in 2*|3*|401|403) ;; *) fail=1 ;; esac
done
[ $fail = 0 ] || { log "health check failed"; rollback; exit 1; }
systemctl enable hitechcloud-edge >/dev/null 2>&1
systemctl disable nginx >/dev/null 2>&1
log "DONE: edge active on 80/443, nginx stopped+disabled (config /etc/nginx kept — edge reads it). Rollback: $0 --rollback"
