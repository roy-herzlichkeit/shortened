# SHORTENED.

**A private file-sharing service with user accounts, quotas and expiring share links.**
I built it from scratch, shipped it to production on AWS, ran it live, and then tore it down cleanly once the project was finished.

> Live at `shortened.herzlichkeit-zero.click` from Nov to Dec 2026. The infrastructure has since been shut down, but the code, the CloudFormation templates and the CI are all in this repo.

---

## What it does

- **Accounts:** sign-up with an email code, sign-in by username or email, password reset, password change, and account deletion that also removes every stored file version.
- **Uploads that skip the server:** the browser uploads straight to object storage (Backblaze B2, which speaks the S3 API) through short-lived presigned URLs. The Go server never touches file bytes; it only **signs** requests.
- **Quotas that hold up:** a per-user storage ledger reserves space before an upload and confirms it after, then reconciles against the bucket, so users can't get past their quota with parallel or abandoned uploads.
- **Share links:** `/s/<code>` links with about 143 bits of randomness, an expiry, and revocation by the owner. No account is needed to download.
- **Two plans:** *Free* (500 MB, 50 MB per file, 7-day links) and *CORPO* (5 GB, files up to 5 GB, 30-day links, its own theme), unlocked with a coupon.

## Tech stack

| Layer | Choice |
| --- | --- |
| Backend | **Go**, standard-library `net/http`, AWS SDK v2 (S3, SESv2) |
| Data | **SQLite** (pure Go, `modernc.org/sqlite`) on its own encrypted EBS volume |
| Storage | **Backblaze B2** through the S3 API and presigned PUT/GET |
| Frontend | Plain HTML/CSS/JS, embedded in the binary. No framework, no build step |
| Email | **Amazon SES** with DKIM and DMARC on the domain |
| Container | Multi-stage Docker, static `CGO_ENABLED=0` binary, non-root, healthcheck |
| Cloud | **AWS**: EC2 (Graviton t4g), CloudFront, Route 53, ACM, SSM Parameter Store, AWS Backup, CloudWatch, SNS, Budgets |
| IaC | **CloudFormation**: 4 stacks (app, email, backup, monitoring) |

## Architecture

```
browser ──HTTPS──▶ CloudFront (ACM cert) ──HTTPS, CloudFront IPs only──▶ EC2 t4g.small
   │                                                                      └ Docker: Go app
   │                                                                      └ /data: SQLite on encrypted EBS
   └──── presigned PUT/GET ────▶ Backblaze B2 (the file bytes never touch the server)
```

- The origin accepts port 443 **only** from CloudFront's managed prefix list. It has no SSH and no key pair; admin access goes through SSM Session Manager.
- The origin has its own Let's Encrypt certificate (DNS-01 through Route 53), renewed automatically by a systemd timer.
- Secrets live in SSM Parameter Store and are written to a 0600 env file at service start. They never appear in the repo or the logs.
- A nightly consistent SQLite copy is followed by a daily AWS Backup snapshot. The data volume has `DeletionPolicy: Snapshot`.
- CloudWatch alarms (status checks, CPU credits, CloudFront 5xx), the CloudWatch agent for memory, disk and app logs, and a monthly budget send alerts to email through SNS.

## Security

- Strict **Content-Security-Policy** (no inline scripts), HttpOnly/Secure/SameSite session cookies, and an **Origin check for CSRF** on every state-changing request.
- **bcrypt** password hashing, per-IP rate limiting on every auth endpoint, and limits on how many codes a mailbox can be sent.
- Responses that don't leak information: "forgot password" always answers the same way.
- IAM for the deploy tooling runs under a **permissions boundary** and is limited to one region, and every resource is tagged.

## Quality and CI

Every push and PR runs GitHub Actions:

- **Go:** `gofmt`, `go vet`, staticcheck, **gosec**, `go test -race` with coverage (80 tests against real SQLite and an in-process fake S3), and `govulncheck`
- **Docker:** hadolint, an image build, a healthcheck that must pass, a non-root check, and an **end-to-end smoke test** (sign-up → session → CSRF → signing → restart persistence → clean SIGTERM)
- **Web:** html-validate, no inline scripts, no HTML built from strings, no auth data in browser storage
- **Secrets:** gitleaks, plus a check that no `.env` is committed
- **CodeQL** (Go and JS) weekly and on every PR, and **Dependabot** for Go modules, base images and Actions

## How I worked

- Every change went through a branch and a pull request reviewed before merge (26 PRs in total).
- Releases followed a routine of local e2e test, PR, EBS backup snapshot, then a rebuild on the live server.
- A staging stack mirrored production until the feature work was done.
- Costs stayed small: one Graviton instance, CloudFront in front, B2 for storage, and a budget alarm watching all of it.
- When the project ended, everything was **torn down** with a scripted, ordered teardown (`deploy/teardown.sh`).

## Run it locally

```bash
cp .env.example .env        # fill in your own B2 bucket and keys
docker build -t shortened .
docker run --env-file .env -p 8091:8080 -v shortened-data:/data shortened
# open http://localhost:8091
```

Every variable is documented in `.env.example`. `CODE_NOTES.md` covers the code and every endpoint, and `deploy/README.md` covers the AWS deployment.

---

*Built by Roy, from the first commit to production to teardown.*
