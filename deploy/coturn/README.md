# coturn: TURN over TLS (5349) with a real certificate

coturn serves TURN over TLS on 5349 with whatever certificate it is given; without
one it presents a self-signed certificate that no client can verify. The reachmy.dev
relay (`rmd-coturn` on biscuits) does exactly that today:
`CN=67.217.246.238`, self-signed, valid to 2036 (checked 2026-12-07 with
`openssl s_client -connect 67.217.246.238:5349`). This directory issues a Let's
Encrypt certificate for a DNS name of the host and keeps it renewed.

TURN only ever carries DTLS ciphertext, so TURNS protects metadata (who relays,
credential usernames, the 5-tuples), not session content. Its practical value is
reachability: TCP 5349 with TLS passes firewalls that drop UDP and plain TCP 3478.

| File | What |
|------|------|
| `issue-turn-cert.sh` | `issue` / `renew` / `install`: certbot in Docker, copy into coturn's TLS dir, reload coturn (SIGUSR2) |
| `rmd-turn-cert.service`, `.timer` | systemd **user** units running `renew` twice a day |

## Which name, which challenge

- **Name.** Clients dial the name directly, so it must resolve straight to the coturn
  host: a DNS-only (grey-cloud) record, never a Cloudflare-proxied one (the proxy does
  not carry 3478 / 5349). On biscuits, `biscuits.brainwires.net` resolves to
  `67.217.246.238` unproxied and is the name to use. (`turn.reachmy.dev` currently
  resolves to Cloudflare proxy addresses, so it cannot be the TURN name as it stands.)
- **Challenge.** HTTP-01 needs TCP 80 reachable from the internet. biscuits is fronted
  by a cloudflared tunnel (see `docs/vps-deployment.md`, "reachmy.dev, as deployed"):
  nothing listens on 80, and a probe of `67.217.246.238:80` on 2026-12-07 got no
  connection. So biscuits uses **DNS-01 through the Cloudflare API**
  (`RMD_ACME_CHALLENGE=dns-cloudflare`, the default), which needs no inbound port.
  A host that does have 80 open and free can use `RMD_ACME_CHALLENGE=http`.

## What the operator supplies (DNS-01)

A **Cloudflare API token**, created at dash.cloudflare.com → My Profile → API Tokens →
Create Token → "Edit zone DNS" template, with:

- Permissions: **Zone → DNS → Edit** (nothing else);
- Zone resources: **Include → Specific zone → brainwires.net** (the zone of the
  certificate's name);
- optionally Client IP Address Filtering to the host's address and a TTL.

Put it in an INI file on the host, readable only by the deploying user:

```sh
mkdir -p ~/.secrets && chmod 700 ~/.secrets
printf 'dns_cloudflare_api_token = %s\n' '<token>' > ~/.secrets/cloudflare-dns.ini
chmod 600 ~/.secrets/cloudflare-dns.ini
```

The script refuses a credentials file that is not mode 600/400 and never reads it; it
mounts it read-only into the certbot container. An ACME email is optional
(`RMD_ACME_EMAIL`; without one the account is registered without contact, so expiry
notices go nowhere — the timer is what keeps it renewed).

## Issue the certificate

On the TURN host, from a checkout of this repository, as a user in the `docker` group:

```sh
# 1. Try against Let's Encrypt staging first (untrusted certificate, no rate limits):
RMD_ACME_STAGING=1 TURN_DOMAIN=biscuits.brainwires.net \
  sh deploy/coturn/issue-turn-cert.sh issue
# 2. The real one (remove the staging state first so certbot does not keep it):
rm -rf ~/rmd-coturn/letsencrypt
TURN_DOMAIN=biscuits.brainwires.net sh deploy/coturn/issue-turn-cert.sh issue
```

This writes `~/rmd-coturn/tls/fullchain.pem` (0644) and `privkey.pem` (0600, owned by
uid 65534, the `nobody` user the coturn image runs as; override with
`RMD_COTURN_UID`), then sends coturn SIGUSR2, on which it re-reads the certificate and
key without dropping allocations.

## Point coturn at it

Add to the coturn container (the production `rmd-coturn` compose under
`~/rmd-coturn`, or `deploy/docker-compose.yml`'s `coturn` service), replacing any
existing `--cert` / `--pkey` that point at the self-signed pair:

```yaml
    volumes:
      - ./tls:/etc/coturn/tls:ro          # ~/rmd-coturn/tls
    command:
      # ... existing flags ...
      - --cert=/etc/coturn/tls/fullchain.pem
      - --pkey=/etc/coturn/tls/privkey.pem
      - --tls-listening-port=5349
```

Then recreate the container once (`docker compose up -d coturn`); later renewals only
signal it. Open **TCP 5349** inbound at the provider firewall too (it is already open
on biscuits: the self-signed listener answers there). coturn ≥ 4.6 built with OpenSSL
≥ 3.5 (biscuits: 4.14.0 / OpenSSL 3.5.6) negotiates TLS 1.3 with X25519MLKEM768; no
TLS flag is needed for that.

## Keep it renewed

```sh
mkdir -p ~/.config/systemd/user
cp deploy/coturn/rmd-turn-cert.service deploy/coturn/rmd-turn-cert.timer ~/.config/systemd/user/
# edit TURN_DOMAIN / paths in the .service if they differ (the unit expects the
# checkout at ~/rmd-dev)
loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user enable --now rmd-turn-cert.timer
systemctl --user start rmd-turn-cert.service && journalctl --user -u rmd-turn-cert -n 20
```

`renew` is a no-op until the certificate is within 30 days of expiry, and reloads coturn
only when the certificate changed.

## Verify

```sh
# A verified chain for the name (exit 0, "Verify return code: 0 (ok)"):
openssl s_client -connect biscuits.brainwires.net:5349 \
  -servername biscuits.brainwires.net -verify_hostname biscuits.brainwires.net \
  -verify_return_error </dev/null 2>&1 | grep -E 'subject=|issuer=|Verify return'
# Post-quantum key exchange (OpenSSL 3.5+ on the checking machine):
openssl s_client -connect biscuits.brainwires.net:5349 -groups X25519MLKEM768 \
  </dev/null 2>&1 | grep -i 'group'
```

The rendezvous does not hand out a `turns:` URL yet: `/api/ice` advertises `stun:`
and `turn:` (UDP and TCP) on `RMD_TURN_HOST:RMD_TURN_PORT` only, and `RMD_ICE` takes
URLs without credentials. Offering
`turns:biscuits.brainwires.net:5349?transport=tcp` to clients is a rendezvous change
(a TLS host/port setting next to `RMD_TURN_HOST`) that only makes sense once this
certificate verifies.
