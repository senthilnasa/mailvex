# Mailvex — Production Docker Deployment Guide

> **Carrier-Grade, Multi-Tenant, Self-Hosted Email Infrastructure Engine**  
> Complete step-by-step instructions for deploying Mailvex across Homelab, Standard, and Enterprise High-Availability Cluster architectures.

---

## Table of Contents

1. [Architecture & Deployment Profiles](#1-architecture--deployment-profiles)
2. [Prerequisites & Port Requirements](#2-prerequisites--port-requirements)
3. [Environment Configuration (`.env`)](#3-environment-configuration-env)
4. [Deployment Profiles](#4-deployment-profiles)
   - [Profile A: Homelab All-in-One (Minimal Footprint)](#profile-a-homelab-all-in-one-minimal-footprint)
   - [Profile B: Standard Production](#profile-b-standard-production)
   - [Profile C: Enterprise High-Availability Cluster (not supported yet)](#profile-c-enterprise-high-availability-cluster-not-supported-yet)
5. [First-Time Access & Setup Wizard](#5-first-time-access--setup-wizard)
6. [Domain Verification & DKIM Configuration](#6-domain-verification--dkim-configuration)
7. [Production Hardening & Reverse Proxy (SSL/TLS)](#7-production-hardening--reverse-proxy-ssltls)
   - [Caddy (Automatic HTTPS)](#caddy-automatic-https)
   - [Nginx Configuration](#nginx-configuration)
8. [Smart-Host Relay Configuration (ISP Port 25 Bypass)](#8-smart-host-relay-configuration-isp-port-25-bypass)
9. [Operational Diagnostics & Maintenance](#9-operational-diagnostics--maintenance)
   - [Mailvex Doctor CLI](#mailvex-doctor-cli)
   - [Cryptographic Backup & Restore](#cryptographic-backup--restore)
   - [Viewing Service Logs](#viewing-service-logs)
10. [Troubleshooting & FAQ](#10-troubleshooting--faq)

---

## 1. Architecture & Deployment Profiles

Mailvex provides three deployment profiles via `MVX_PROFILE`:

| Profile | Target Environment | Memory Footprint | Architecture | Compose File |
|---|---|---|---|---|
| **`homelab`** | Homelabs, Edge nodes, IoT hubs, Single-board computers | **< 200MB RAM** | Single unified process (API + Console + Inbound SMTP + Outbound Worker) with MariaDB 11.4 & Redis 7.2 | [`deploy/compose/docker-compose.homelab.yml`](../deploy/compose/docker-compose.homelab.yml) |
| **`standard`** | Startups, SMBs, Single Cloud Instances (VPS) | **~500MB RAM** | One API container that also runs the delivery worker and SMTP edge, state on a volume | [`deploy/compose/docker-compose.standard.yml`](../deploy/compose/docker-compose.standard.yml) |
| **`cluster`** | High-volume senders, Multi-node enterprise | **Dynamic Scale** | Not supported yet (nodes do not share state); planned: API tier behind HAProxy, Prometheus & Grafana | [`deploy/compose/docker-compose.cluster.yml`](../deploy/compose/docker-compose.cluster.yml) |

---

## 2. Prerequisites & Port Requirements

### System Requirements
* **Docker Engine:** Version 24.0 or newer
* **Docker Compose:** Version 2.20 or newer
* **OS:** Linux (Ubuntu, Debian, AlmaLinux, Rocky), macOS, or Windows with WSL2

### Network Port Allocation

| Port | Protocol | Service | Required Access | Purpose |
|---|---|---|---|---|
| **`8080`** | TCP / HTTP | Mailvex Web Console & REST API | Internal / Reverse Proxy | Admin operator dashboard, API dispatch |
| **`25`** | TCP / SMTP | Public MX Edge | Public Internet (Inbound & Outbound) | Direct mail delivery and receiving |
| **`587`** | TCP / SMTP | Client Submission | Authenticated Users / Apps | Submission edge with mandatory STARTTLS |
| **`2525`** | TCP / SMTP | Alternate Submission | Local LAN / IoT devices | Unencrypted / internal submission fallback |
| **`3000`** | TCP / HTTP | Grafana Dashboards | Admins *(Cluster Profile only)* | Observability & delivery telemetry |
| **`9090`** | TCP / HTTP | Prometheus Engine | Internal *(Cluster Profile only)* | Metrics collection |

---

## 3. Environment Configuration (`.env`)

Before starting the containers, create your environment file in the repository root:

```bash
cp .env.example .env
```

### Generating the Cryptographic Master KEK (Key Encryption Key)
Mailvex employs envelope encryption to secure per-tenant data encryption keys (DEK), stored credentials, and DKIM private keys. Generate a cryptographically strong 32-byte master key:

```bash
# On Linux / macOS:
openssl rand -base64 32

# On Windows (PowerShell):
[Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Minimum 0 -Maximum 256 }))
```

Copy the generated key and set it in your `.env`:

```ini
# Operational Profile: homelab | standard | cluster
MVX_PROFILE=homelab

# App & HTTP Server
MVX_APP_ENV=production
MVX_APP_PORT=8080
MVX_APP_URL=https://mail.yourdomain.com

# Master Encryption Key (32-byte Base64)
MVX_MASTER_KEY=bWFpbHZleC1ob21lbGFiLTMyYnl0ZS1tYXN0ZXJrZWs=
MVX_KEK_PROVIDER=env

# Database Configuration (MariaDB 11.4+)
MVX_DB_HOST=mariadb
MVX_DB_PORT=3306
MVX_DB_USER=mailvex
MVX_DB_PASSWORD=your_secure_db_password
MVX_DB_NAME=mailvex

# Redis Configuration (Redis 7.2+)
MVX_REDIS_ADDR=redis:6379
MVX_REDIS_PASSWORD=

# Platform FQDN & Reverse DNS hostname
MVX_PLATFORM_HOST=mail.yourdomain.com
MVX_SMTP_HOSTNAME=mail.yourdomain.com
# Optional: host customer domains `include:` in SPF (defaults to MVX_PLATFORM_HOST)
MVX_SPF_HOST=_spf.mail.yourdomain.com
```

> **SPF include host.** Customer domains are told to publish `v=spf1 include:<MVX_SPF_HOST> -all`.
> That host must carry its own SPF record listing every IP the worker sends from, e.g.
> `_spf.mail.yourdomain.com TXT "v=spf1 ip4:<SENDING_IP> -all"`. If `MVX_PLATFORM_HOST` is a CNAME
> (to a proxy or load balancer) it cannot hold a TXT record, and including it makes receivers report
> **SPF PERMERROR** — set `MVX_SPF_HOST` to a dedicated name like the one above instead.

---

## 4. Deployment Profiles

### Profile A: Homelab All-in-One (Minimal Footprint)

The Homelab profile consolidates the Web Console, REST API, SMTP Edge, and Delivery Worker into a single multi-arch container running alongside lightweight MariaDB and Redis services.

```bash
# 1. Clone the repository
git clone https://github.com/senthilnasa/mailvex.git
cd mailvex

# 2. Build and launch the stack
docker compose -f deploy/compose/docker-compose.homelab.yml up -d --build

# 3. Verify container health
docker compose -f deploy/compose/docker-compose.homelab.yml ps
```

Expected output:
```text
NAME                IMAGE                            STATUS                   PORTS
mailvex-homelab     mailvex/mailvex-allinone:latest  Up (healthy)             0.0.0.0:25->25/tcp, 0.0.0.0:2525->2525/tcp, 0.0.0.0:8080->8080/tcp
mailvex-mariadb     mariadb:11.4                     Up (healthy)             3306/tcp
mailvex-redis       redis:7.2-alpine                 Up (healthy)             6379/tcp
```

---

### Profile B: Standard Production

The API container runs the REST API, the console backend, the delivery worker, the SMTP edge (25, 587) and
webhooks, with its state saved under the `mailvex_data` volume.

```bash
# 1. Build and launch the standard production stack
docker compose -f deploy/compose/docker-compose.standard.yml up -d --build

# 2. Verify containers
docker compose -f deploy/compose/docker-compose.standard.yml ps
```

Services started:
* `mailvex-api`: REST API, delivery worker (MX delivery, retries, DKIM signing), SMTP edge and webhooks.
* `mailvex-standard-db`, `mailvex-standard-redis`: started for the planned shared storage; not used yet.

> There is no separate worker container. Mailvex's state lives in the API process, so a worker in another
> process would have an empty queue; `mailvex-worker` refuses to start for that reason.

---

### Profile C: Enterprise High-Availability Cluster (not supported yet)

> **Not supported yet.** Each API node keeps its own state, so two nodes behind a load balancer do not
> share domains, keys, sessions or the queue. Run a single API node (Profile B) until shared storage lands.
> The Helm chart is set to one replica for the same reason.

The cluster profile provisions an API tier behind an HAProxy load balancer with Prometheus and Grafana monitoring:

```bash
docker compose -f deploy/compose/docker-compose.cluster.yml up -d
```

* **HAProxy Dashboard:** `http://your-server-ip:8404`
* **Grafana Dashboards:** `http://your-server-ip:3000` (Pre-configured with deliverability, latency, and queue depth metrics)
* **API Entrypoint:** `http://your-server-ip:80`

---

## 5. First-Time Access & Setup Wizard

Once your containers are running:

1. Open your browser and navigate to:  
   **`http://localhost:8080`** (or your server IP / domain).
2. **Administrator password:** set `ADMIN_PASSWORD` (12+ characters) before the first start. Without
   it the first admin gets a random password nobody knows. There is no default password: the old
   `Password123!` is public and is refused at sign-in.
3. **Set or reset the administrator password:** set `MVX_ADMIN_RESET_TOKEN` to a long random value,
   restart, then:
   ```bash
   curl -X POST http://localhost:8080/v1/auth/reset-admin \
     -H "Content-Type: application/json" \
     -H "X-Admin-Reset-Token: <the same value>" \
     -d '{"email":"admin@yourdomain.com","password":"<new password, 12+ characters>"}'
   ```
   This signs out every session of that admin. Then empty `MVX_ADMIN_RESET_TOKEN` and restart, which
   turns the endpoint off again.

---

## 6. Domain Verification & DKIM Configuration

To send emails with carrier-grade deliverability, register and verify your sending domain:

1. In the Web Console, go to **Domains** &rarr; **Add Domain** (e.g. `mail.yourdomain.com`).
2. Mailvex automatically generates an **RSA 2048-bit DKIM Key Pair** and DNS verification tokens.
3. Add the following records to your public DNS provider (Cloudflare, Route53, Namecheap, etc.):

| Record Type | Host / Name | Target / Content | Purpose |
|---|---|---|---|
| **TXT** | `_mailvex-verify.mail.yourdomain.com` | `mailvex-verify=<token_from_console>` | Domain Ownership Verification |
| **TXT** | `mvx._domainkey.mail.yourdomain.com` | `v=DKIM1; k=rsa; p=<public_key>` | Cryptographic DKIM Signature |
| **TXT** | `mail.yourdomain.com` | `v=spf1 include:<MVX_SPF_HOST> -all` | Sender Policy Framework (SPF) |
| **TXT** | `_dmarc.mail.yourdomain.com` | `v=DMARC1; p=none; rua=mailto:dmarc-reports@<MVX_PLATFORM_HOST>` | DMARC policy; reports come to Mailvex |
| **MX** (priority 10) | `bounce.mail.yourdomain.com` | `<MVX_PLATFORM_HOST>` | Bounces come back to Mailvex |
| **TXT** | `bounce.mail.yourdomain.com` | `v=spf1 include:<MVX_SPF_HOST> -all` | SPF for the Return-Path |
| **CNAME** | `track.mail.yourdomain.com` | `track.<MVX_PLATFORM_HOST>` | Branded tracking links (optional) |

   Instead of typing them, use **Zone file** (download and import into your provider), **Import & check**
   (upload your provider's zone export to see what is missing), or **Publish to DNS provider** (Cloudflare or
   DigitalOcean: paste an API token; existing SPF records are merged, not duplicated).

4. In the console, click **Verify Domain** (or call `POST /v1/domains/{id}/verify`). Once confirmed, status transitions to `Verified (Active)`.

> **Bounces need port 25.** Mailvex receives bounces, complaints and inbound mail on TCP 25
> (`MVX_SMTP_INBOUND_PORT`; submission on `MVX_SMTP_SUBMISSION_PORT`, 587). Publish the port and make sure
> `MVX_PLATFORM_HOST` resolves to this server. Without it, bounced addresses are never suppressed.
>
> **Open/click tracking** needs `MVX_TRACKING_URL` (defaults to `MVX_APP_URL`) set to the public `https://`
> address that serves the API. With a localhost or loopback address tracking is skipped and a warning is logged.
> Turn tracking on per domain in the console, or per message with `track_opens` / `track_clicks`.

#### Records in the platform's own zone (once per installation)

| Record Type | Host / Name | Target / Content | Purpose |
|---|---|---|---|
| **A** | `<MVX_PLATFORM_HOST>` | this server's IP | SMTP (bounces, DMARC reports) and the API |
| **TXT** | `*._report._dmarc.<MVX_PLATFORM_HOST>` | `v=DMARC1` | Lets providers send DMARC reports for every hosted domain to `dmarc-reports@<MVX_PLATFORM_HOST>` (RFC 7489 §7.1); without it most providers send none |
| **A** / **CNAME** | `track.<MVX_PLATFORM_HOST>` | this server | Target of customers' `track.<domain>` CNAMEs |

DMARC aggregate reports are read from the zip, gzip or XML attachment and shown per domain under
**DMARC reports** (API: `GET /v1/domains/{id}/dmarc-reports`). Reports for domains not hosted here are dropped.

#### Branded tracking links (optional)

With `MVX_TRACKING_CUSTOM_DOMAINS=true`, open/click links use `track.<sending domain>` (same scheme and path as
`MVX_TRACKING_URL`) once that domain's tracking CNAME has verified. Those names need TLS certificates on this
server. With Caddy, issue them on demand and let Mailvex approve each name:

```caddy
{
    on_demand_tls {
        ask http://localhost:8080/internal/tls/ask
    }
}

https:// {
    tls {
        on_demand
    }
    reverse_proxy localhost:8080
}
```

`/internal/tls/ask?domain=<name>` answers 200 only for `track.<domain>` of a hosted domain whose CNAME verified.

---

## 7. Production Hardening & Reverse Proxy (SSL/TLS)

Do not expose port 8080 unencrypted to the public internet. Use a reverse proxy to terminate SSL/TLS.

### Caddy (Automatic HTTPS)

Create a `Caddyfile`:

```caddy
mail.yourdomain.com {
    reverse_proxy localhost:8080
}
```

Start Caddy:
```bash
caddy run
```
*Caddy automatically obtains and renews Let's Encrypt / ZeroSSL certificates.*

---

### Nginx Configuration

Create `/etc/nginx/sites-available/mailvex.conf`:

```nginx
server {
    listen 80;
    server_name mail.yourdomain.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name mail.yourdomain.com;

    ssl_certificate /etc/letsencrypt/live/mail.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/mail.yourdomain.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

---

## 8. Smart-Host Relay Configuration (ISP Port 25 Bypass)

Send through a relay instead of straight to recipients' mail servers when this server cannot send
directly:

* the provider blocks outbound port 25 (deferrals with `dial tcp ...:25: i/o timeout`), or
* the sending IP has no reverse DNS (PTR) that resolves back to it. Gmail then defers mail with
  `421 4.7.23 ... does not have a PTR record`. The lasting fix is a PTR from your ISP; a relay
  delivers in the meantime.

Set the relay in `.env` and recreate the API container. Every outbound message then goes through
it:

```bash
MVX_RELAY_HOST=smtp-relay.gmail.com   # empty = deliver directly (default)
MVX_RELAY_PORT=587                    # default 587; 465 with MVX_RELAY_TLS=tls
MVX_RELAY_TLS=starttls                # starttls (default) | tls | none (trusted LAN only)
MVX_RELAY_USERNAME=                   # empty for a relay that admits this server by IP
MVX_RELAY_PASSWORD=
```

```bash
docker compose --env-file .env -f deploy/compose/docker-compose.standard.yml up -d api
docker compose --env-file .env -f deploy/compose/docker-compose.standard.yml logs api | grep relay
# "outbound mail goes through a relay" confirms it
```

* **TLS is required.** With `starttls`, a relay that does not offer STARTTLS, or whose certificate
  does not verify, gets nothing: the message is deferred and retried. A username with
  `MVX_RELAY_TLS=none` is refused at startup.
* Mailvex greets the relay with `MVX_SMTP_HOSTNAME`, keeps the bounce (VERP) return path and
  DKIM-signs each message with the sending domain, so DKIM, and with it DMARC, still pass.
* Add the relay's SPF to your sending domains, e.g. `include:_spf.google.com`.

#### Google Workspace SMTP relay (no password)

1. Admin console &rarr; **Apps &rarr; Google Workspace &rarr; Gmail &rarr; Routing &rarr; SMTP relay service** &rarr; **Configure**.
2. **Allowed senders:** *Any addresses*, unless every sending domain is a Workspace domain or alias.
3. **Authentication:** *Only accept mail from the specified IP addresses* &rarr; this server's public egress IP.
4. **Encryption:** *Require TLS encryption*. Save; it can take up to an hour to apply.
5. In `.env`: `MVX_RELAY_HOST=smtp-relay.gmail.com`, port `587`, TLS `starttls`, no username.
   `MVX_SMTP_HOSTNAME` must be a name under one of your Workspace domains: Google uses the
   greeting to find your account.

#### Providers with a login (Amazon SES, SendGrid, Mailgun, Brevo, ZeptoMail)

Set `MVX_RELAY_HOST`, `MVX_RELAY_PORT=587`, and the SMTP credentials the provider issues in
`MVX_RELAY_USERNAME` / `MVX_RELAY_PASSWORD`. Verify each sending domain with the provider first.

---

## 9. Operational Diagnostics & Maintenance

### Mailvex Doctor CLI
Run diagnostic audits on network connectivity, database latency, and DNS resolution:

```bash
# In Homelab container:
docker compose -f deploy/compose/docker-compose.homelab.yml exec mailvex mailvex doctor

# In Standard container:
docker compose -f deploy/compose/docker-compose.standard.yml exec api mailvex doctor
```

Sample audit output:
```text
[✓] Kernel File Descriptors: 1048576 (Optimal)
[✓] MariaDB Database Connectivity: Latency 1.2ms
[✓] Redis Stream Queue: Connected
[✓] Master KEK Verification: Valid AES-256-GCM
[✓] Outbound Port 25 Check: Reachable
[✓] Reverse DNS (PTR): Verified mail.yourdomain.com
```

---

### Cryptographic Backup & Restore

Mailvex includes backup utilities signed with HMAC-SHA256:

```bash
# Create encrypted backup archive:
docker compose -f deploy/compose/docker-compose.homelab.yml exec mailvex \
  mailvex backup create --output=/var/lib/mailvex/backup.tar.gz

# Restore from backup archive:
docker compose -f deploy/compose/docker-compose.homelab.yml exec mailvex \
  mailvex backup restore --input=/var/lib/mailvex/backup.tar.gz
```

---

### Viewing Service Logs

```bash
# Follow all container logs:
docker compose -f deploy/compose/docker-compose.homelab.yml logs -f

# Follow the API (it includes the delivery worker):
docker compose -f deploy/compose/docker-compose.standard.yml logs -f api
```

---

## 10. Troubleshooting & FAQ

### Q: Port 8080 is already in use by another application.
**A:** Edit your compose file or `.env` and change the host port mapping:
```yaml
ports:
  - "8090:8080" # Maps local port 8090 to Mailvex port 8080
```

### Q: My emails are deferred with "connection failed: dial tcp ...:25: i/o timeout".
**A:** Your cloud provider or ISP has blocked outbound port 25. Configure a **Smart-Host Relay** on port 587 (Section 8) to bypass the ISP block.

### Q: Gmail defers mail with "421 4.7.23 ... does not have a PTR record".
**A:** The IP your mail leaves from has no reverse DNS, or it does not resolve back to that IP. Ask the
ISP that owns the IP to set a PTR to a host name whose A record is that IP (for example
`mailout.example.com`). Until it is in place, send through a relay (Section 8). Deferred mail is retried
for up to 72 hours.

### Q: How do I test email sending without external deliverability?
**A:** Generate an API Key with `environment: test` (prefix `mvx_test_...`). Messages sent with test keys are captured in the in-memory development sink at `GET /v1/messages/development` without generating external network traffic.

### Q: Where are health check probes for Kubernetes or load balancers?
* **Liveness:** `GET /health` (Returns HTTP 200)
* **Readiness:** `GET /ready` (Verifies database connection pool and Redis cache)
* **Metrics:** `GET /metrics` (Prometheus-compatible format)
