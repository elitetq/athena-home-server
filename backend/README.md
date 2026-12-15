# Back end (not started)

Planned: the API that the dashboard calls, running on the Pi behind a Cloudflare Tunnel.

Language is not decided yet (Kotlin is the front runner). Put the whole back-end project in this folder, for example a Gradle project for Kotlin.

## Security plan

- Auth runs here, on the Pi. The front end never decides who is allowed to do what.
- Passwords hashed with Argon2, 2FA with TOTP, rate-limited login.
- Sessions in HttpOnly, Secure, SameSite cookies.
- Every action endpoint (wake PC, Pi-hole, lockdown, SD reset) checks the session.
- Secrets live in a local `.env` that is never committed.
