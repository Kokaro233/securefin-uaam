# SecureFin UAAM

SecureFin is a local user authentication and authorisation prototype. It covers mailbox verification, password and authenticator TOTP sign-in, recovery codes, sessions, three roles, fresh verification for sensitive actions and security auditing. The read-only demo account is an ownership test resource; it does not provide payments or transfers. Frontend work remains paused.

## Install

Use Python 3.13, Docker and Docker Compose v2. Commands below use this Mac's Colima context and separately installed `docker-compose`. On another machine, use `docker compose` and omit `--context colima`.

From the repository root:

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r apps/api/requirements.lock
.venv/bin/python -m pip install --no-deps --no-build-isolation ./apps/api
.venv/bin/python -m pip install --require-hashes -r apps/api/requirements-dev.lock
cp .env.example .env
.venv/bin/python scripts/prepare_local.py
.venv/bin/python scripts/prepare_ingress.py
```

The tracked `.env.example` is a configuration template, not a real credential file. The setup script generates distinct database passwords, authentication/TOTP/recovery keys and a persistent RSA key. Generated files in `.env.runtime` and `.secrets/` are ignored and have restricted permissions. Existing configuration is preserved. Never commit these files.

An installation from the first review needs one new, distinct `MAINTENANCE_DB_PASSWORD` in `.env.runtime`. Generate a 48-character hexadecimal value with `openssl rand -hex 24`, save it locally, and keep every existing key and password. New installations generate this value automatically.

## Start with local HTTPS

```sh
docker-compose --context colima --env-file .env.runtime --env-file .env.ingress -f compose.backend.yml -f compose.ingress.yml up --build -d
curl --cacert .secrets/ingress-ca.pem https://localhost:8443/health/ready
```

Migration must complete before the API starts. The readiness response is `{"status":"ready"}`. Use the same Compose arguments followed by `ps` to check services. API, audit and mail workers have health checks. PostgreSQL and Redis stay private. Only `https://localhost:8443` is published on host loopback. The ingress accepts TLS 1.3 and rejects TLS 1.2, untrusted certificates and incorrect hostnames. Do not disable certificate verification or install the test CA in system trust.

Without `compose.ingress.yml`, the base backend publishes HTTP only on `127.0.0.1:8080` for development. This is not an HTTPS deployment. The development OpenAPI schema is available at `/openapi.json` on that HTTP endpoint. The HTTPS gateway does not expose it.

## Real email

Configure these values in `.env` before the first setup run, or update their existing entries in `.env.runtime`:

| Variable | Use |
| --- | --- |
| `EMAILJS_SERVICE_ID` | Connected mail service |
| `EMAILJS_OTP_TEMPLATE_ID` | Registration verification template |
| `EMAILJS_RESET_TEMPLATE_ID` | Separate password reset template |
| `EMAILJS_PUBLIC_KEY` | Account public key |
| `EMAILJS_PRIVATE_KEY` | Backend-only private key |

Both templates receive `email`, `passcode` and `time`. Both credentials expire after five minutes. Registration uses six random digits. Password reset retains a high-entropy 43-character credential, sent as `passcode` in the email and submitted as `token` to the API. Let that long credential wrap in the template; do not truncate or transform it.

EmailJS must explicitly allow non-browser API access in Account → Security. Keep private-key authorisation enabled. Registration and reset return 503 when configuration is missing. A 202 response means the task was accepted, not that mail was delivered.

After configuration, add `--profile mail` to the Compose startup command. The API attempts initial delivery after committing the task, and the separate worker handles persistent retries. See [delivery and audit](docs/audit.md) for lease and duplicate-delivery limits.

## Backblaze B2 WORM

Use a dedicated private bucket with Object Lock. Save configuration in an ignored `.env.b2`:

```dotenv
B2_ENDPOINT=https://s3.REGION.backblazeb2.com
B2_REGION=REGION
B2_BUCKET=DEDICATED_BUCKET
B2_RETENTION_DAYS=1
B2_KEY_ID=
B2_APPLICATION_KEY=
```

Use an S3-compatible application key restricted to that bucket and the `events/` prefix. Required worker capabilities are `listBuckets`, `listFiles`, `readFiles`, `writeFiles`, `readFileRetentions` and `writeFileRetentions`. Do not grant `deleteFiles`, key management or governance bypass. Never use the master key in the worker.

Add `--env-file .env.b2` and `-f compose.b2.yml`:

```sh
docker-compose --context colima --env-file .env.runtime --env-file .env.ingress --env-file .env.b2 -f compose.backend.yml -f compose.ingress.yml -f compose.b2.yml --profile mail up --build -d
```

One day is the test retention setting. Agree on the actual demonstration retention period. COMPLIANCE protects verified object versions within their retention periods, not future events, unarchived tasks or storage availability. Delivery uses retries and reconciliation rather than exactly-once promises. Without the B2 override, PostgreSQL development archival is available but is not WORM.

## Accounts and roles

Public registration always creates a Customer. Staff and administrators use controlled, one-off bootstrap with migration-role credentials:

```sh
docker-compose --context colima --env-file .env.runtime -f compose.backend.yml run --rm migration python -m app.workers.bootstrap --email ADMIN_MAILBOX --role System_Admin
```

Bootstrap sets no public default password and creates no session. The owner must request email verification, prove mailbox ownership, set a password, enrol TOTP and sign in normally. Role choices are `Customer`, `Support_Staff` and `System_Admin`. `--demo-account` creates a read-only resource only in local/test environments. There is no bootstrap HTTP endpoint.

Customers can read their own demo account. Internal support staff can read a masked Customer directory. Administrators manage users, roles, states, revoke-all and audit records; this does not grant access to customer balances. Sensitive mutations require fresh verification bound to the session, action, target and value. Role, state and password changes invalidate old sessions.

## Optional Google sign-in

Google defaults to disabled with `GOOGLE_OIDC_ENABLED=false`. Do not enable it for a demonstration until real browser authorisation and the final BFF callback are tested. Enabling requires the client ID, backend-only client secret and registered callback URI. Existing provider-replacement tests are not real Google acceptance evidence. Linked Google identity remains a first factor; SecureFin TOTP is still required. The paused frontend's browser-context controls require separate acceptance.

## Tests and maintenance

```sh
docker-compose --context colima --env-file .env.runtime -f compose.backend.yml build database cache
M1_DOCKER_CONTEXT=colima M1_POSTGRES_IMAGE=securefin-postgres:local M2_REDIS_IMAGE=securefin-redis:local bash tests/fixtures/run-m1-db.sh
```

This creates disposable PostgreSQL and Redis containers, runs migrations and tests, checks role permissions and backup/restore, then tests downgrade and upgrade. It never uses the development database. The three-role E2E test authenticates through actual API routes with a controlled inbox; real EmailJS and B2 are tested separately. Local TLS checks are in `tests/fixtures/verify-ingress.py`; its rate-limit check should run only against the isolated acceptance stack.

Maintenance uses a dedicated account that may execute only a fixed cleanup function. Run before/after a local demonstration or through an explicitly configured deployment schedule:

```sh
docker-compose --context colima --env-file .env.runtime -f compose.backend.yml --profile maintenance run --rm maintenance
```

Each call removes at most 500 expired rows per category. Active enrolment references, active leases and audit history are preserved. Repeated execution is safe. It does not delete B2 objects or shorten retention. The maintenance account cannot directly read passwords, modify roles, delete audit records or run DDL.

## Security scope and troubleshooting

Passwords use salted Argon2id; sensitive TOTP/mail fields use AES-256-GCM; recovery codes use HMAC. JWTs use RS256, trusted keys and 15-minute lifetimes. Every protected request also checks Redis and current database identity/state/version.

The prototype uses separate local keys with versioning and rotation, not independent KMS. Sensitive-field encryption is not whole-database or backup encryption. Gateway validation and limits are not a full WAF. TLS 1.3 is verified at the local ingress; internal local connections are private but not all encrypted. Final Cookie/Origin/BFF checks remain separate. No unsafe MFA-disable or manual recovery bypass is provided for losing every second factor.

| Symptom | Check |
| --- | --- |
| Missing Compose variable | Run setup; older installations need a new maintenance password. |
| Registration/reset returns 503 | Check EmailJS configuration and non-browser access. |
| 202 but no email | Inspect redacted delivery logs, attempts, provider rejection and template recipient. |
| MFA_PENDING | Verify the authenticator code, then exchange the single-use proof. |
| TOTP just used is rejected | Wait for the next time step; do not weaken replay protection. |
| Direct API returns 403 | Use the gateway. A user token does not replace the service credential. |
| Required dependency fails | Expect 503 and no sensitive mutation; investigate using the request ID. |
| RETENTION_ENDED | The recorded B2 lock expired; use a new controlled sample for current checks. |

401 means invalid authentication, 403 denied permissions, 404 missing/hidden resources, 409 a state conflict, 429 rate limiting and 503 unavailable dependencies. Unexpected errors use generic 500 responses with request IDs. Failure must not grant access or fabricate success.

## Evidence and source export

Developer results are separate from independent QA. Historical evidence retains original timestamps and source fingerprints; its base commit must not be presented as containing later changes. See [second backend review](docs/backend-review-v2.md), [security controls](docs/security-controls.md) and [deployment](docs/deployment/backend.md). Scan results do not establish a vulnerability-free system or full ASVS certification.

After reviewed changes are committed and the working tree is clean:

```sh
.venv/bin/python scripts/export_release.py --output /private/tmp/securefin-release
```

This exports tracked code with the root README, `.env.example`, dependency manifests, real Git history and source hashes, plus a separate evidence ZIP. It excludes local secrets and caches. Independent Q4 SAST, DAST and manual abuse testing must be performed by the assigned tester against a specified SHA. Developer tests cannot be presented as independent work. No push occurs until the agreed final push stage.
