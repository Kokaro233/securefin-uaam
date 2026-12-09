# SecureFin – User Authentication & Authorisation Module (UAAM)

SecureFin Bhd. is the online bank we assumed in our report. What we built is the "secure sign-in and permissions" part of its website.

That means the registration and sign-in part, plus which pages each of the three kinds of people (customers, support staff and administrators) can open. For example, a customer can only see their own account, support staff can look up customer details but cannot see balances, and only an administrator can change other people's roles.

In detail, it can:

- Register with an email address. You have to enter the code from the email to prove the address belongs to you.
- Sign in with two steps: 1. enter your password, 2. enter the 6-digit code from an authenticator app on your phone (TOTP).
- If you lose your phone, sign in with the recovery codes you saved when you registered.
- Show which devices you are signed in on, and let you sign them out.
- Use three roles: Customer, Support_Staff and System_Admin. Each role sees different pages and can use different functions.
- Ask you to verify yourself again before sensitive actions such as changing a password or a role.
- Keep an audit record of every sign-in and every account change.

Online test site: **https://securefin.asia**

Register with your own email, then scan the QR code with an authenticator app on your phone, and you can sign in.

(The balances in the accounts are sample data for the demo. The system has no transfer or payment functions.)

## From my teammates' design to my code

Q1 (threat modelling and risk assessment) and Q2 (secure design and architecture) were done by my teammates. They used STRIDE to find 8 possible attacks (T1–T8) and designed a protection for each one.

I was responsible for Q3.1 (turning that design into working code in a Git repository) and Q3.3 (this README). The ASVS mapping in Q3.2 and the security testing in Q4 were done by my other teammates.

The table shows the protection my teammates designed on the left, and what I actually did in the code on the right:

| Threat | Teammates' design (Q2.4) | My implementation | Code location |
| --- | --- | --- | --- |
| T1 Trying leaked passwords in bulk to sign in | Gateway rate limiting + TOTP two-step verification | One source can send at most 60 requests per minute, anything more is blocked; repeated wrong passwords on one account are limited too; even with the right password, you cannot sign in without the code from the phone | `apps/api/app/workers/gateway.py`, `modules/authentication`, `modules/mfa` |
| T2 Someone else gets the sign-in token | HttpOnly / Secure / SameSite=Strict cookie + TLS 1.3 | The sign-in token (JWT) stays on the web server, so scripts in the browser cannot read it; it sits in a `__Host-` cookie with HttpOnly, Secure and SameSite=Strict, only travels over HTTPS, and is not sent along by other websites; the token expires after 15 minutes and stops working as soon as you sign out | `apps/web/src/app/api`, `modules/sessions` |
| T3 Changing or forging the sign-in token | RS256 signature + strict checks | The token is signed with an RS256 private key, so changing any character breaks the signature and it is rejected; only RS256 is accepted, unsigned tokens are not; expired tokens, tokens not valid yet and tokens meant for another system are all rejected | `modules/sessions` |
| T4 SQL injection | Parameterised queries + input checks | Every database query uses SQLAlchemy parameter binding, so user input is only treated as plain text and never run as an SQL command; every request has its format checked first and is rejected if it is wrong | `modules/identity`, `modules/authorization` |
| T5 An account is changed and nobody can tell who did it | Append-only audit log that cannot be changed (WORM) | An account change and its audit record are saved together: either both are saved or neither is, so a change can never happen without a record; a separate audit program then uploads the records to Backblaze B2 with a lock period, and during that period nobody can delete or change them, including me; after the upload it reads the record back to check the content | `modules/audit`, `app/workers` |
| T6 Probing which emails are registered | Same error message for every case | A missing email and a wrong password show the same message; when the email does not exist, the system still does a fake password calculation so both cases take about the same time | `modules/authentication` |
| T7 Sending a large number of requests in a short time | WAF + Gateway rate limiting | The gateway blocks requests that are too large, badly formatted or too slow; password hashing is expensive, so the number of hashes running at the same time is limited; verification emails cannot be resent without limit | `app/workers/gateway.py`, `modules/email_verification` |
| T8 A normal user using administrator functions | Role-based permissions (RBAC) + checking every time | Each role can only open its own pages, and customers can only see their own data; every request reads the current role from the database again instead of just trusting what the token says; before an administrator changes someone's role or status they must verify again, and that verification can only be used for that one change | `modules/authorization`, `modules/security` |

A few parts are different from the original design: I did not use a separate KMS, there is no whole-database encryption, and there is no full WAF. The reasons and effects are in "Known limitations" below.

## What I built (backend)

The backend is written with Python's FastAPI and split into several separate programs, all started together with Docker Compose:

- **migration**: creates the database tables and each account's permissions on first start, then exits.
- **api**: the main program, handling registration, sign-in and permission checks.
- **gateway**: the only entry point reachable from outside. It only accepts TLS 1.3 connections and handles rate limiting and request checks.
- **mail**: sends registration codes and password reset emails (through EmailJS).
- **audit**: stores audit records in PostgreSQL, or in Backblaze B2 cloud storage (with a lock period, nothing can be deleted during it).
- **PostgreSQL** (database) and **Redis** (stores sign-in state): only on Docker's internal network, not reachable from outside.

Key points:

- **Passwords**: the database does not store the password itself. Each password is combined with a random string first, then turned into a scrambled value with Argon2id and stored. So two people with the same password get different stored values, and even if the database is stolen, it is very hard to work out the passwords.
- **Other sensitive data**: TOTP secrets and email codes that have not been sent yet are encrypted in the database with AES-256-GCM. Recovery codes are not stored as they are either; only a value calculated with a key (HMAC) is stored, and each code can only be used once.
- **Sign-in state**: a JWT expires after 15 minutes. Besides checking the token itself, every request also checks Redis and the database to make sure the session is still valid and the account has not been disabled. After a password, role or account status change, every previous sign-in on every device stops working.
- **Separate database accounts**: normal running, creating tables, auditing and cleanup each use their own database account with only the permissions it needs. If one account leaks, the damage is limited. For example, the cleanup account can only run one fixed cleanup function and nothing else.
- **Fail closed on errors**: 401 means wrong identity, 403 means no permission, 404 means the resource does not exist or you are not allowed to know it exists, 429 means too many requests, and 503 means a dependency such as the database is temporarily unavailable. Any error means the action is refused. Error messages never contain SQL or keys, only a request ID to help with troubleshooting.
- **Container hardening**: the API and background programs do not run as root, the file system is read-only, and unneeded system permissions are removed. Even if one program is compromised, an attacker can do very little.

## Web demo (frontend)

The assignment brief did not ask for a frontend. I built this website so the backend's security features can be seen and tried by clicking, which makes the demo clearer.

- The website is written with Next.js. The browser only talks to the web server, and the web server carries the sign-in token to the backend. This approach is called BFF (Backend for Frontend). The benefit is that the token always stays on the server and the browser cannot get it.
- **Click the character Cipher in the bottom-right corner** to start an 11-step security tour. It takes you from sign-in, through the customer and administrator pages, to the support staff page, pointing at things on the page and explaining the matching security feature at each step.
- After signing in, choose **Demo Mode** in the "Choose your experience" pop-up to enter a sample environment kept apart from real data, and switch between three roles: Nat (Customer), Ethan (Support Staff) and Belle (System Admin). Click the avatar in the top-right corner to switch. Demo Mode only uses sample data and does not affect your own account.
- The images and character animations (GIFs) on the website were generated with GPT Image 2, then cropped and organised by me into web assets. The related files are included in the report appendix.
- It works on both phones and computers.

## Setup

Install these first:

- Python 3.13
- Node.js 22 and npm
- Docker and Docker Compose v2

Folder structure:

```
apps/api/        Backend (FastAPI) and backend tests
apps/web/        Web demo (Next.js)
infra/           Database and Redis image settings, and the Caddy settings for the server
scripts/         Scripts to generate keys and certificates, and to deploy to the server
tests/           End-to-end check scripts and web tests
compose.*.yml    Docker Compose settings
.env.example     Configuration template (no real keys inside)
```

Run these in order from the repository root:

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r apps/api/requirements.lock
.venv/bin/python -m pip install --no-deps --no-build-isolation ./apps/api
.venv/bin/python -m pip install --require-hashes -r apps/api/requirements-dev.lock
cp .env.example .env
.venv/bin/python scripts/prepare_local.py
.venv/bin/python scripts/prepare_ingress.py
(cd apps/web && npm ci)
```

The two `prepare_*.py` scripts generate all passwords, keys and local certificates automatically, so nothing needs to be filled in by hand. Anything already generated is not overwritten, so running them again is fine.

All dependencies are locked to fixed versions: Python uses `requirements.lock` with hash checks, and the web app uses `package-lock.json`. So every install gets exactly the same versions, and nobody can quietly swap them.

## Configuration and environment variables

The configuration is split across several files. Apart from the `.env.example` template, all of them are listed in `.gitignore` and are never committed to Git:

| File | Where it comes from | What is inside |
| --- | --- | --- |
| `.env` | I fill it in by hand | EmailJS service ID, template IDs, public key and private key |
| `.env.runtime` | Generated by `prepare_local.py` | Passwords for each database account, the Redis password, encryption keys (`AUTH_TOKEN_KEY`, `MFA_LOCAL_KEY`, `MFA_RECOVERY_KEY`), JWT signing settings, `APP_ENV` |
| `.env.ingress` | Generated by `prepare_ingress.py` | `INGRESS_SERVICE_KEY` (the key the gateway uses to prove to the API that "this request came through me") and the gateway certificate |
| `apps/web/.env.local` | Generated the first time `web-local.mjs` runs | `BFF_TRANSACTION_KEY` (the key that encrypts the temporary cookie while sign-in is halfway through) |
| `.env.server` | Generated on the server by `scripts/server/start.sh` | The site domain and the server's own `BFF_TRANSACTION_KEY` |
| `.env.b2` | I fill it in by hand (optional) | The Backblaze B2 bucket name and a key that can only access that bucket |

Variables to watch out for:

- `APP_ENV`: can only be `local`, `test`, `staging` or `production`. With `staging` or `production`, the database and Redis must use TLS connections, otherwise the system refuses to start.
- `EMAILJS_*`: if these are empty, registration and password reset return 503, because no email can be sent. You also need to turn on "Allow EmailJS API for non-browser applications" in the EmailJS dashboard.
- `GOOGLE_OIDC_ENABLED`: defaults to `false`, which means Google sign-in is turned off.

## Key storage

- Generated keys are kept in `.env.runtime`, `.env.ingress` and the `.secrets/` folder, with file permission 600 so only the current user can read them.
- The RSA private key that signs JWTs is kept separately in `.secrets/`, and only the API can read it.
- Each purpose has its own key. For example, encrypting TOTP secrets and signing JWTs do not use the same key, so if one leaks, the others are not affected.
- Keys carry version numbers (for example `MFA_KEY_VERSION` and `SESSION_RETIRED_PUBLIC_KEYS`). When a key is replaced, the old one can be kept for a while to open data encrypted before, so changing keys does not lock existing users out.
- Before committing, I run `scripts/check_local_secrets.py`. It checks every file that would be committed for any real key or password that slipped in.
- Never commit `.env*` (except `.env.example`) or `.secrets/`. Running the setup scripts again does not replace existing keys, because once a key changes, data encrypted with it can no longer be opened.

## TLS

This is how data travels from the browser to the database:

```
Browser ──HTTPS──▶ Web server ──TLS 1.3──▶ Gateway ──Docker internal network──▶ API / PostgreSQL / Redis
```

- **Browser to web server**: the online version gets a real Let's Encrypt certificate automatically through Caddy. For local development, HTTPS runs with the certificate made by the setup script.
- **Web server to gateway**: only TLS 1.3 is accepted. Older TLS 1.2, unknown certificates and certificates with the wrong domain name are all rejected. Through `NODE_EXTRA_CA_CERTS`, the web server additionally trusts only the root certificate we generated, without installing it on the computer.
- **After the gateway**: the API, database and Redis are on Docker's private network and cannot be reached from outside, but not all of these connections are encrypted (see "Known limitations").
- The website also sends security response headers: HSTS tells the browser to only use HTTPS from then on, and CSP only lets the page load our own scripts, which lowers the risk of injected malicious scripts.

## Running the prototype

**Online version**

Open https://securefin.asia, register with your own email and enter the code you receive. Then scan the QR code on the page with an authenticator app on your phone (for example Google Authenticator or Microsoft Authenticator). From then on, every sign-in needs the 6-digit code from the app.

**How to use the website**

1. Register and sign in as described above. Save the recovery codes shown at the end of registration.
2. After signing in, a "Choose your experience" window pops up. Select **Demo Mode** and click **Continue**.
3. Click the small character **Cipher** in the bottom-right corner, then click **Start tour**.
4. Cipher guides you step by step and points at the part of the page he is talking about. On a normal step, read it and click the glowing **Next** button. When he says **Your turn!**, do what he points at (for example click a tab), and the tour moves on by itself.
5. In the middle of the tour he asks you to switch accounts. Click the avatar in the top-right corner and pick **Belle · System Admin** first. After the audit logs, switch again to **Ethan · Support Staff**. The support page lists five sample customers (`CUS-1001` to `CUS-1005`); click any customer ID to look them up. This shows what each role can and cannot do.
6. Click Cipher at any time to pause or end the tour.

**Running locally**

1. Start the backend, including the TLS gateway and the mail program:

```sh
docker compose --env-file .env.runtime --env-file .env.ingress \
  -f compose.backend.yml -f compose.ingress.yml --profile mail up --build -d
curl --cacert .secrets/ingress-ca.pem https://localhost:8443/health/ready
```

When you see `{"status":"ready"}`, the backend is ready.

2. Start the website:

```sh
node scripts/web-local.mjs --https
```

3. Open https://127.0.0.1:3000. Because the local certificate is self-generated, the browser warns that the site is not secure the first time. Choose to continue.

**Optional: storing audit records in Backblaze B2**

Put the B2 settings in `.env.b2`, then add `--env-file .env.b2 -f compose.b2.yml` to the start command. The B2 key can only write and read in the `events/` folder, and cannot delete anything.

**Creating support staff and administrator accounts**

Anyone who registers on the website is always a customer. Support staff and administrators can only be created from the command line. There is no way to do it on the website, so nobody can register themselves as an administrator through it:

```sh
docker compose --env-file .env.runtime -f compose.backend.yml run --rm migration \
  python -m app.workers.bootstrap --email EMAIL --role System_Admin
```

This command does not set a default password. The account owner still has to verify the email, set a password and link an authenticator themselves.

**Deploying to a server**

The online version runs on an Ubuntu cloud server, with Caddy handling the HTTPS certificate. On your own computer, run:

```sh
bash scripts/server/deploy.sh ubuntu@SERVER_IP DOMAIN
```

The script sends the currently committed code to the server, generates the keys there and then starts everything. The keys are only generated on the server and never pass through my computer.

## Running the tests

The backend tests start a brand-new PostgreSQL and Redis just for the test and remove them afterwards, so the normal development database is never touched:

```sh
docker compose --env-file .env.runtime -f compose.backend.yml build database cache
M1_POSTGRES_IMAGE=securefin-postgres:local M2_REDIS_IMAGE=securefin-redis:local bash tests/fixtures/run-m1-db.sh
```

It tests, in order: creating the tables, all pytest tests, each database account's permissions, backup and restore, and rolling the database structure back to an older version and upgrading it again.

Web tests:

```sh
node --test tests/web/*.test.mjs
```

The script that checks the TLS gateway is `tests/fixtures/verify-ingress.py`. It confirms that TLS 1.2 and wrong certificates really are rejected.

These are all tests I ran myself as the developer. The independent security testing (SAST, DAST and abuse-case testing) is done by my teammates in Q4.

## Known limitations

- **No separate KMS**: keys are stored in local files with restricted permissions and can be replaced, but the program itself can read the private key. A real launch should hand the keys to a dedicated key management service (KMS) or hardware (HSM).
- **Only sensitive fields are encrypted, not the whole database**: TOTP secrets and email codes are encrypted, but the database files and backups themselves are not encrypted as a whole.
- **The gateway is not a full WAF**: it can rate limit and check request size and format, but it does not have the attack rule sets of a professional firewall, and it cannot withstand large-scale traffic attacks.
- **All web users share one rate limit**: everyone's requests reach the gateway from the same source, the web server, so the 60 requests per minute are shared by everyone. When many people test at the same time, you may see "too many requests". Just wait a minute.
- **Not all internal connections are encrypted**: the API, database and Redis behind the gateway use Docker's private network without TLS everywhere. Switching to the `staging` or `production` environment forces encryption.
- **The default audit storage is not truly undeletable**: audit records only become impossible to change or delete once B2 is configured. By default they are stored in PostgreSQL, where normal accounts cannot change them, but the database administrator still can.
- **Google sign-in is off by default**: the full sign-in flow in a real browser has not been fully tested yet, so it stays off for now.
- **Losing both the authenticator and the recovery codes means you cannot sign in**: the system gives no way to turn off or bypass two-step verification, not even for administrators. I designed it this way on purpose so there is no back door. The cost is that this account can no longer be signed in to.
- **Sign-in response times are not guaranteed to be identical**: the fake password calculation already narrows the time difference between "email exists" and "email does not exist", but cannot make them exactly the same.
- **The online site is only for the demo**: it runs on a small server with 2 CPU cores and 2 GB of memory, set to `APP_ENV=local`, and is not a real production environment.

## Troubleshooting

| What happens | What to do |
| --- | --- |
| A variable is missing on start | Run the two `prepare_*.py` scripts first, and include every `--env-file` in the start command |
| Registration or password reset returns 503 | Check the EmailJS settings in `.env`, and whether non-browser API access is turned on in the EmailJS dashboard |
| The page says the email was sent, but nothing arrives | Check the spam folder first, then the mail container's logs. "Sent" on the page only means the task was handed over, not that the email definitely arrived |
| "Too many requests" with a countdown | The rate limit was hit; wait for the countdown to finish and try again |
| A code I just used is rejected | Each code can only be used once; wait for the app to show the next code |
| I changed phones and lost my authenticator | Sign in with the recovery codes saved when you registered |
| Calling the API directly, skipping the gateway, returns 403 | The API only accepts requests passed on by the gateway, so always go through the gateway |
| The browser says the certificate is not secure when opening the local site | It is the certificate generated by the setup script; just choose to continue. Do not install this test certificate on your computer |

## Git history

- Commits started on 2026-11-23, with 64 commits in total. Each feature or fix was done on its own branch and then merged back into `main` (there are another 57 merge records).
- Each feature or fix was done on its own `feat/*` or `fix/*` branch and merged into `main` with `--no-ff`, so the history clearly shows what each step did.
- The `Git_Log_Export` folder contains `GIT_LOG.txt`, an export of the Git history made with this command. The copy in the submitted code archive is exported again just before packing, so it includes every commit:

```sh
git log --graph --date=iso > Git_Log_Export/GIT_LOG.txt
```
