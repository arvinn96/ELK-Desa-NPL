# ELK-DESA Business Command Centre

The NPL projection dashboard, served only to signed-in users. Administrators manage who has access, publish new dashboard versions, and review an audit trail.

- **Runtime:** Bun 1.3 (single file, `index.ts`, no runtime dependencies)
- **Database:** PostgreSQL (Railway plugin, `DATABASE_URL`)
- **Hosting:** Railway, deployed from this repository through the `Dockerfile`

## Functional scope

| Area | What it does |
|---|---|
| Sign-in | Username and password. Uses the same design as the dashboard (Inter, black and red ELK-DESA brand). |
| Roles | **Viewer** sees the dashboard only. **Admin** also gets User access, Audit trail and Dashboard content. |
| User access (`/admin`) | Create users with temporary passwords, reset passwords, enable or disable users, promote or demote, unlock, force sign-out, delete. |
| Dashboard content (`/admin#publish`) | Upload a new month-end `.html` file. The previous versions stay available for one-click rollback. |
| Audit trail (`/admin/audit`) | Every sign-in, failure, lockout and admin action, with the source IP. Can be exported to CSV. |

## Security controls

| Control | Implementation |
|---|---|
| Password storage | Argon2id (`Bun.password`) |
| Password policy | At least 10 characters, with upper case, lower case and a number. Users must change their password at first sign-in and after an admin reset. |
| Brute-force protection | The account locks for 15 minutes after 5 failed attempts. Each IP is limited to 30 attempts per 15 minutes. Unknown usernames get the same response and timing as wrong passwords. |
| Sessions | Random 256-bit token. Only its SHA-256 hash is stored in the database. Cookie is `HttpOnly`, `Secure` and `SameSite=Strict`. Sessions expire after 8 hours, or after 60 minutes idle. A password change revokes all other sessions. |
| CSRF | `SameSite=Strict`, plus an Origin/Referer host check on every POST. |
| Headers | CSP, HSTS, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Cache-Control: no-store` |
| Segregation | An admin cannot disable, demote, delete or reset their own account. The last active admin cannot be removed. |
| Audit | `audit_log` table. The app only ever inserts into it, never updates or deletes. The CSV export guards against formula injection. |
| Change integrity | Each published dashboard is recorded with its SHA-256 fingerprint, the publisher and a timestamp. |

## Environment variables

| Variable | Required | Purpose |
|---|---|---|
| `DATABASE_URL` | yes | `${{Postgres.DATABASE_URL}}` |
| `ADMIN_USERNAME` | first run | Creates the first administrator, only if no admin exists yet |
| `ADMIN_PASSWORD` | first run | That administrator's temporary password (must be changed at first sign-in) |
| `ADMIN_FULL_NAME` | no | Display name for the first administrator |
| `ADMIN_RESET_PASSWORD` | no | Break-glass: resets `ADMIN_USERNAME` to this temporary password once (audit-logged, change forced at next sign-in). Remove after use. |
| `PORT` | no | Railway sets this automatically |

After the first administrator has signed in, you can remove `ADMIN_PASSWORD`. It is ignored once an admin exists.

## Monthly refresh

1. Produce the new dashboard `.html` file.
2. Sign in as an admin, go to **User access → Dashboard content**, upload the file and add a version note.
3. All users see the new version straight away. To roll back, click **Restore** on an earlier version.

You can also commit a new `dashboard.html` to this repository. On deploy it is published automatically as a new version, provided that exact file (same SHA-256) is not already in the version history. That rule means a rollback done in the admin console is not undone by a later redeploy.

## Local development

```bash
DATABASE_URL=postgres://user:pass@localhost:5432/elk COOKIE_SECURE=false \
ADMIN_USERNAME=admin ADMIN_PASSWORD='ChangeMe12345' bun dev
```
