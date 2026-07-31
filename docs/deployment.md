# Deployment

How AwanaSecure is hosted, why that architecture was chosen, and the exact
procedures for deploying, migrating, verifying, rolling back and restoring it.

Nothing in this document records a secret value. Environment variables are named
so you know what to set; their contents live only in the platform's secret
store and in a gitignored local cache.

---

## 1. Why this architecture

The system is five services with three different key custodies. Any hosting
choice had to keep that intact, because collapsing it is the one thing that
would invalidate the project's central claim.

The constraints that decided it:

| Constraint | Consequence |
|---|---|
| Four services must be unreachable from the internet | Rules out any platform whose free tier gives every service a public URL |
| No local Docker (virtualisation disabled on the build machine) | Images must build **in the cloud** from a Dockerfile |
| Student budget | Needs a real free tier, not a trial |
| `SameSite=Strict` session cookies | Frontend and API must share an origin |
| The browser does CKKS in WebAssembly | Correct `application/wasm` MIME and a CSP allowing `wasm-unsafe-eval` |

### The same-origin decision

The frontend's nginx reverse-proxies `/api/*` to the API over the private
network. This was not a convenience:

A platform hostname such as `*.azurecontainerapps.io`, `*.run.app` or
`*.fly.dev` sits on the [Public Suffix List](https://publicsuffix.org/). Two
subdomains of one of those are therefore **cross-site**, not same-site, so a
`SameSite=Strict` cookie issued by an API subdomain would never be sent by a
frontend on a sibling subdomain. The options were to weaken the cookie to
`SameSite=None`, buy a custom domain, or put both behind one origin. The proxy
was the only one that costs nothing and weakens nothing.

It also removes CORS entirely, lets the CSP stay `connect-src 'self'`, and
reduces the public surface from two services to one.

### Chosen: Azure Container Apps

| Requirement | How it is met |
|---|---|
| Five independently deployed services | Five container apps, each its own revision, image and scaling |
| Four genuinely private | `--ingress internal` — no public FQDN is issued at all |
| Build without local Docker | `az acr build` builds in Azure from the repo Dockerfiles |
| Free | Container Apps free grant (180k vCPU-s, 360k GiB-s, 2M requests/month) plus Azure for Students ($100, no card) |
| HTTPS | Automatic and managed on the external ingress |
| Secrets | Container Apps secrets, referenced as `secretref:` |

**Rejected, and why:** Render's free tier publishes every service (private
services are $7/mo each); Fly.io and Cloud Run both require a card; Oracle
Always Free requires a card for verification and its ARM capacity is
unreliable; a single VM running Compose is cheapest but means patching a server.

**GitHub Codespaces** is used as a *validation* environment, not as hosting. It
is the only environment available to this project that can execute
`docker-compose.yml`, so it proves the images and the Compose topology before
anything is deployed. It stops when idle, so it is not a submission URL.

---

## 2. Topology

```
                            Internet
                               │
                               │ HTTPS (managed certificate)
                               ▼
              ┌────────────────────────────────────┐
              │  frontend            PUBLIC        │
              │  nginx + built React bundle        │
              │  serves /  and proxies /api/*      │
              │  holds: CKKS public key (browser)  │
              └───────────────┬────────────────────┘
                              │ private, in-environment
                              ▼
              ┌────────────────────────────────────┐
              │  api                 INTERNAL      │
              │  JWT, RBAC, workflow, audit        │
              │  holds: NO CKKS key, NO plaintext  │
              └──────┬──────────────────┬──────────┘
                     │                  │
        ciphertext   │                  │  evidence bundle
        only         ▼                  ▼
   ┌──────────────────────┐   ┌──────────────────────────────┐
   │ he-engine  INTERNAL  │   │ decryption-service  INTERNAL │
   │ public + relin +     │   │ SOLE holder of the CKKS      │
   │ Galois keys          │   │ secret key (sealed by        │
   │ cannot decrypt       │   │ BANK_KEK), own database      │
   └──────────────────────┘   └───────────────┬──────────────┘
                                              │ payment instruction
                                              ▼
                              ┌──────────────────────────────┐
                              │ bank-sim          INTERNAL   │
                              │ no CKKS key of any kind      │
                              └──────────────────────────────┘

   PostgreSQL: two databases, two credentials.
     awana_payroll  <- api      (ciphertext + metadata, no plaintext salary)
     awana_bank     <- decryption-service (sealed key, decrypted payslips)
```

**Public:** the frontend only.
**Private:** api, he-engine, decryption-service, bank-sim — internal ingress, no
public FQDN. `deploy/azure/verify.sh` asserts this by querying
`ingress.external` on each app and failing if any is `true`.

---

## 3. Environment variables

Named here; **values never recorded in this repository**. Generated by
`deploy/azure/deploy.sh` and stored as Container Apps secrets.

| Variable | Which service | Purpose |
|---|---|---|
| `JWT_SECRET_KEY` | api | Signs access and refresh tokens |
| `FIELD_ENCRYPTION_KEY` | api | AES-256-GCM for employee bank details |
| `SERVICE_TOKEN` | api, he-engine, decryption-service | Service-to-service authentication |
| `DATABASE_URL` | api | Application database, `sslmode=require` |
| `BANK_KEK` | **decryption-service only** | Seals the CKKS secret key at rest |
| `BANK_DATABASE_URL` | decryption-service | Its own database |
| `BANK_CHANNEL_TOKEN` | decryption-service, bank-sim | Payment channel credential |
| `BANK_ADMIN_TOKEN` | bank-sim | Bank operator view |
| `SEED_DEFAULT_PASSWORD` | seed job | Demo account password |
| `SEED_SIGNING_PASSPHRASE` | seed job | Demo approval-key passphrase |
| `COOKIE_SECURE` | api | `1` in production |
| `TRUSTED_PROXY_HOPS` | all | `1` behind the platform proxy; `0` (default) otherwise |
| `API_UPSTREAM` | frontend | Internal address nginx proxies `/api` to |
| `PORT` | all | Injected by the platform |

`BANK_KEK` is set on exactly one app. `verify.sh` fails if it appears on the
API, HE engine or bank simulator.

**Why redeploys reuse secrets rather than regenerate them:** rotating
`JWT_SECRET_KEY` invalidates every live session, `FIELD_ENCRYPTION_KEY` orphans
every sealed bank account, and `BANK_KEK` makes every stored CKKS secret key
permanently unrecoverable — and with it every encrypted batch. They are cached
in `deploy/azure/.secrets.env` (gitignored, `0600`).

---

## 4. Deploying

Prerequisites, done once by the account owner:

```bash
az login
az account set --subscription <id>
```

Then:

```bash
./deploy/azure/deploy.sh          # infrastructure, images, five apps
./deploy/azure/migrate.sh         # both databases, seed, register signers
./deploy/azure/verify.sh https://<frontend-fqdn>
```

`deploy.sh --plan` prints the target and changes nothing.
`deploy.sh --images` rebuilds and rolls images without touching infrastructure.

To stretch the credit, skip the managed database:

```bash
DB_MODE=external \
DATABASE_URL='postgresql+psycopg://...?sslmode=require' \
BANK_DATABASE_URL='postgresql+psycopg://...?sslmode=require' \
./deploy/azure/deploy.sh
```

### What migrate.sh does, and why as two jobs

The application database is migrated with the API's credential and the
decryption service's database with its own. Neither service is handed the
other's connection string merely to run a migration, which would undo the
separation the rest of the design maintains.

It then seeds synthetic data and runs `scripts/register_signers.py`. That last
step matters: seeded users get their approval keys written straight into the
database, so the decryption service has never been told about them, and a
signed batch would be refused at the boundary with `unknown_signer`.

---

## 5. Rollback

Container Apps keeps every revision, so rollback is a traffic switch, not a
rebuild.

```bash
# What is deployed now
az containerapp revision list -n awanasecure-api -g awanasecure-rg \
  --query "[].{revision:name, created:properties.createdTime, active:properties.active}" -o table

# Send all traffic to a known-good revision
az containerapp ingress traffic set -n awanasecure-api -g awanasecure-rg \
  --revision-weight <previous-revision>=100

# Or redeploy a specific image tag (tags are the git short SHA)
az containerapp update -n awanasecure-api -g awanasecure-rg \
  --image <registry>.azurecr.io/awanasecure-api:<sha>
```

**Rolling back a migration is different and needs care.** Alembic can step down
with `alembic downgrade -1`, but the audit log is append-only by database
trigger and signed batches are immutable, so a downgrade that would drop those
tables will fail — correctly. Prefer rolling the application back to a revision
compatible with the current schema.

Full teardown, destructive:

```bash
az group delete -n awanasecure-rg --yes
```

---

## 6. Backup and restore

**What must survive:** the application database (ciphertext, signatures, audit
chain), the decryption service's database (sealed key, payslips) and `BANK_KEK`.

Losing `BANK_KEK` is unrecoverable. Every CKKS secret key is sealed under it, so
without it every encrypted batch is permanently unreadable — the sealed key in
the database is useless on its own. Keep it in a password manager or an Azure
Key Vault outside the resource group, not only in `.secrets.env`.

Azure Database for PostgreSQL Flexible Server takes automatic daily backups
with a 7-day retention by default:

```bash
# Point-in-time restore to a new server
az postgres flexible-server restore \
  --resource-group awanasecure-rg \
  --name awanasecure-pg-restored \
  --source-server awanasecure-pg \
  --restore-time "2026-07-31T09:00:00Z"

# Manual logical backup
pg_dump "$DATABASE_URL" -Fc -f awana_payroll.dump
pg_dump "$BANK_DATABASE_URL" -Fc -f awana_bank.dump
```

Restoring the decryption service's database **without** the matching `BANK_KEK`
recovers payslips but not the ability to decrypt anything new. If the registry
of authorised signers is lost, rebuild it with `scripts/register_signers.py`,
which reads public keys only.

---

## 7. Verification

`deploy/azure/verify.sh` checks the deployment from outside, then runs
`deploy/azure/smoke.py`, which drives a real payroll cycle through the deployed
services using the same headless client as the local suite — genuine CKKS
encryption, genuine server-side evaluation, genuine decryption at the boundary.

It asserts:

- the public URL serves over HTTPS with `nosniff`, `DENY`, and a CSP whose
  `connect-src` is `'self'`;
- all four internal apps report `ingress.external = false`;
- the API answers only through the proxy, and demands authentication;
- `BANK_KEK` is absent from the API, HE engine and bank simulator; the bank
  simulator additionally has no database credential;
- a batch reaches `paid` with five distinct approvers;
- the HE record shows Microsoft SEAL, with non-zero scalar multiplications,
  rotations and ciphertext additions;
- the reconciliation delta is **non-zero but under RM0.005** — zero would
  suggest plaintext arithmetic had crept in somewhere;
- every payslip is exact after rounding to the sen;
- a replayed release returns the same bank reference, and a paid batch refuses
  a second signature;
- an inflated control total is refused;
- the audit chain verifies;
- no recent log line matches a salary, key or credential pattern.

---

## 8. Cost

| Item | Cost |
|---|---|
| Container Apps | Free grant: 180k vCPU-s, 360k GiB-s, 2M requests/month. Apps scale to zero. A demo sits inside this: **~$0** |
| Container Registry (Basic) | ~$5/month |
| PostgreSQL Flexible Server B1ms | ~$12–15/month — **the main cost** |
| Egress | Negligible at demo volume |

Azure for Students gives **$100 and 12 months, no card**. With the managed
database that is roughly 5–6 months. With `DB_MODE=external` pointed at a free
Neon database, recurring cost drops to about $5/month and the credit covers the
full 12 months.

The decryption service runs with `min-replicas: 1` rather than scaling to zero:
unsealing the CKKS secret key and loading Galois keys takes long enough that a
cold start in the middle of a payroll run looks like a failure. That is the one
component with a standing cost, and it is deliberate.

---

## 9. Limitations of the deployment

- **Not yet executed.** At the time of writing the manifests, verification and
  smoke test are complete and the smoke test passes against the local stack,
  but no Azure deployment has been performed — that needs an account action.
  This document describes what the scripts do, not a run that has happened.
- **`BANK_KEK` lives in a Container Apps secret**, not an HSM or Key Vault. A
  subscription owner can read it. Production custody belongs in Key Vault with
  managed identity.
- **Service-to-service auth is a shared bearer token**, not mutual TLS. Internal
  ingress means only apps in the same environment can reach those services, so
  the token is defence in depth rather than the only control.
- **Rate limiting is per-instance.** `RATE_LIMIT_STORAGE_URI` is `memory://`, so
  with more than one replica the effective limit multiplies. Point it at Redis
  for a real deployment.
- **The bank is simulated.** No money moves. The deployment is labelled an
  academic demonstrator and seeded only with synthetic data.
- **Codespaces is validation, not hosting.** It stops when idle.

See [`limitations.md`](limitations.md) for the system's own limitations, which
are separate from the deployment's.
