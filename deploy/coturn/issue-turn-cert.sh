#!/bin/sh
# Issue / renew a real (Let's Encrypt) certificate for coturn's TURN-over-TLS
# listener (5349) and hand it to the running coturn container.
#
# coturn without a configured certificate presents a self-signed one (on the
# reachmy.dev relay: CN=<public IP>), which no TURN client can verify, so a
# `turns:` URL is useless until this runs. TURN carries only DTLS ciphertext, so
# TURNS protects metadata (who relays to whom, credentials' usernames), not session
# content — but a verifiable certificate is what makes it worth offering.
#
# certbot runs in Docker (nothing installed on the host). Two ACME challenges:
#
#   dns-cloudflare (default)  DNS-01 through the Cloudflare API. Works without any
#                             inbound port, which is the case on a host fronted by
#                             a cloudflared tunnel (nothing listens on 80). Needs a
#                             Cloudflare API token, scoped Zone -> DNS -> Edit on the
#                             zone of TURN_DOMAIN only, in an INI file (0600):
#                               dns_cloudflare_api_token = <token>
#                             passed as RMD_CF_CREDENTIALS. This script never reads
#                             the file; it mounts it read-only into the certbot
#                             container.
#   http                      HTTP-01 with certbot's standalone server on port 80.
#                             Needs TCP 80 reachable from the internet (provider
#                             firewall included) and free on the host.
#
# Usage (on the TURN host, as a user in the `docker` group):
#   TURN_DOMAIN=biscuits.brainwires.net \
#   RMD_CF_CREDENTIALS=$HOME/.secrets/cloudflare-dns.ini \
#     sh deploy/coturn/issue-turn-cert.sh issue      # first certificate
#   sh deploy/coturn/issue-turn-cert.sh renew        # from the timer; no-op until due
#   sh deploy/coturn/issue-turn-cert.sh install      # re-copy + reload only
#
# Environment (defaults in brackets):
#   TURN_DOMAIN            the name clients dial; must resolve straight to the
#                          coturn host (DNS-only / grey cloud, never proxied)
#                          [biscuits.brainwires.net]
#   RMD_ACME_CHALLENGE     dns-cloudflare | http [dns-cloudflare]
#   RMD_CF_CREDENTIALS     Cloudflare INI (dns-cloudflare only)
#                          [$HOME/.secrets/cloudflare-dns.ini]
#   RMD_ACME_EMAIL         ACME account email; unset = register without one
#   RMD_ACME_STAGING       1 = Let's Encrypt staging (test the setup first) [0]
#   RMD_LE_DIR             certbot state (/etc/letsencrypt inside the container)
#                          [$HOME/rmd-coturn/letsencrypt]
#   RMD_COTURN_TLS_DIR     where coturn reads fullchain.pem / privkey.pem, mounted
#                          at /etc/coturn/tls in the container [$HOME/rmd-coturn/tls]
#   RMD_COTURN_CONTAINER   the coturn container to reload [rmd-coturn]
#   RMD_COTURN_UID         uid coturn runs as in the container; owns privkey.pem
#                          (coturn/coturn images run as nobody) [65534]
#   RMD_CERTBOT_IMAGE      overrides the pinned certbot image
set -eu

cmd="${1:-}"
TURN_DOMAIN="${TURN_DOMAIN:-biscuits.brainwires.net}"
CHALLENGE="${RMD_ACME_CHALLENGE:-dns-cloudflare}"
CF_INI="${RMD_CF_CREDENTIALS:-$HOME/.secrets/cloudflare-dns.ini}"
LE_DIR="${RMD_LE_DIR:-$HOME/rmd-coturn/letsencrypt}"
TLS_DIR="${RMD_COTURN_TLS_DIR:-$HOME/rmd-coturn/tls}"
CONTAINER="${RMD_COTURN_CONTAINER:-rmd-coturn}"
COTURN_UID="${RMD_COTURN_UID:-65534}"

die() { echo "issue-turn-cert: $*" >&2; exit 1; }

case "$CHALLENGE" in
  dns-cloudflare) IMAGE="${RMD_CERTBOT_IMAGE:-certbot/dns-cloudflare:v4.0.0}" ;;
  http) IMAGE="${RMD_CERTBOT_IMAGE:-certbot/certbot:v4.0.0}" ;;
  *) die "RMD_ACME_CHALLENGE must be dns-cloudflare or http (got '$CHALLENGE')" ;;
esac

case "$cmd" in
  issue | renew | install) ;;
  *)
    sed -n '2,50p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
command -v docker >/dev/null 2>&1 || die "docker is required"
mkdir -p "$LE_DIR"

# certbot in a throwaway container; state lives in $LE_DIR.
certbot() {
  case "$CHALLENGE" in
    dns-cloudflare)
      [ -f "$CF_INI" ] || die "no Cloudflare credentials at $CF_INI (see the header)"
      # The token must not be world/group readable; certbot warns, we refuse.
      perms=$(stat -c %a "$CF_INI" 2>/dev/null || stat -f %Lp "$CF_INI")
      [ "$perms" = 600 ] || [ "$perms" = 400 ] || die "$CF_INI must be mode 600 (is $perms)"
      docker run --rm \
        -v "$LE_DIR:/etc/letsencrypt" \
        -v "$CF_INI:/run/secrets/cloudflare.ini:ro" \
        "$IMAGE" "$@" \
        --dns-cloudflare \
        --dns-cloudflare-credentials /run/secrets/cloudflare.ini \
        --dns-cloudflare-propagation-seconds 30
      ;;
    http)
      docker run --rm -p 80:80 \
        -v "$LE_DIR:/etc/letsencrypt" \
        "$IMAGE" "$@" --standalone
      ;;
  esac
}

# Copy the live certificate where coturn reads it, if it changed, and reload.
install_cert() {
  live="$LE_DIR/live/$TURN_DOMAIN"
  [ -f "$live/fullchain.pem" ] || die "no certificate for $TURN_DOMAIN under $LE_DIR (run: issue)"
  mkdir -p "$TLS_DIR"
  if [ -f "$TLS_DIR/fullchain.pem" ] && cmp -s "$live/fullchain.pem" "$TLS_DIR/fullchain.pem"; then
    echo "certificate for $TURN_DOMAIN unchanged; coturn not reloaded"
    return 0
  fi
  # `live/` holds symlinks into `archive/`; cat follows them. The key is written
  # via a temp file so coturn never reads a half-written one.
  umask 077
  cat "$live/fullchain.pem" > "$TLS_DIR/fullchain.pem.new"
  cat "$live/privkey.pem" > "$TLS_DIR/privkey.pem.new"
  chmod 0644 "$TLS_DIR/fullchain.pem.new"
  chmod 0600 "$TLS_DIR/privkey.pem.new"
  # coturn (uid $COTURN_UID in the container) must read the key; the directory
  # is bind-mounted read-only, so ownership carries over.
  if [ "$(id -u)" = 0 ]; then
    chown "$COTURN_UID" "$TLS_DIR/privkey.pem.new"
  else
    docker run --rm -v "$TLS_DIR:/tls" --entrypoint chown "$IMAGE" \
      "$COTURN_UID" /tls/privkey.pem.new
  fi
  mv "$TLS_DIR/fullchain.pem.new" "$TLS_DIR/fullchain.pem"
  mv "$TLS_DIR/privkey.pem.new" "$TLS_DIR/privkey.pem"
  echo "installed the certificate for $TURN_DOMAIN in $TLS_DIR"
  # coturn re-reads its certificate and key on SIGUSR2 without dropping
  # allocations; restart only if the container is not running.
  if docker kill --signal=USR2 "$CONTAINER" >/dev/null 2>&1; then
    echo "coturn ($CONTAINER) reloaded its TLS certificate (SIGUSR2)"
  else
    echo "WARNING: could not signal $CONTAINER; restart coturn to load the certificate" >&2
  fi
}

staging=""
[ "${RMD_ACME_STAGING:-0}" = 1 ] && staging="--test-cert"

case "$cmd" in
  issue)
    if [ -n "${RMD_ACME_EMAIL:-}" ]; then
      account="--email $RMD_ACME_EMAIL"
    else
      account="--register-unsafely-without-email"
    fi
    # shellcheck disable=SC2086 # $account / $staging are deliberately split
    certbot certonly --non-interactive --agree-tos $account $staging \
      --key-type ecdsa --elliptic-curve secp256r1 \
      --cert-name "$TURN_DOMAIN" -d "$TURN_DOMAIN"
    install_cert
    ;;
  renew)
    # Renewal keeps the ACME server the certificate was issued from.
    certbot renew --non-interactive --cert-name "$TURN_DOMAIN"
    install_cert
    ;;
  install)
    install_cert
    ;;
esac
