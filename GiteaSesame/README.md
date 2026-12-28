# GiteaSesame — Gitea OAuth2 "Skip local 2FA" source bypass via local password/Basic auth

**Product:** Gitea (`go-gitea/gitea`)  
**Affected:** v28.5.0 (tag commit `e8593fc0200c32cf9a6511de73fe87d93f8fceb2`); earlier versions with OAuth2 `two_factor_policy=skip` are expected to share the logic  
**Fixed:** upstream commit `04fa0f0383998598ff466812867cba64516678f2` (PR #40636, "fix(auth): don't skip 2FA on password sign-in for OAuth2 source users", fixes issue #35426)  
**Severity:** Medium — CVSS 3.1 6.8 (`AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N`)  
**CWE:** CWE-287 (improper authentication), CWE-306 (missing authentication for critical function)

## Root cause

An administrator can configure a Gitea OAuth2 authentication source with the
"Skip local 2FA" policy (`two_factor_policy = "skip"`), intended for deployments where
the OAuth2 provider already performs its own second factor. Gitea stores the policy in
`models/auth/source.go`:

```go
func (source *Source) TwoFactorShouldSkip() bool {
    return source.TwoFactorPolicy == "skip"
}
```

The same helper is consulted for **local password** authentication paths that never
involve the OAuth2 provider:

- Web password login, `routers/web/auth/auth.go:333`:
  `if source.TwoFactorShouldSkip() { handleSignIn(ctx, u, form.Remember); return }`
  This returns before `auth.HasTwoFactorOrWebAuthn()` and before the redirect to
  `/user/webauthn` or `/user/two_factor`.
- HTTP Basic auth, `services/auth/basic.go:156`:
  `if !source.TwoFactorShouldSkip() { ... WebAuthn / TOTP checks ... }`
  When the skip flag is set, both checks are bypassed.

For a user attached to an OAuth2 source with `skip`, Gitea verifies the supplied local
password against its own database (`UserSignIn`) and then skips the user's enrolled
second factor entirely. A password alone — through the web form or HTTP Basic auth —
produces a fully authenticated session/API identity even though the account has
WebAuthn (or TOTP) enrolled. The OAuth2 provider's 2FA was never involved because the
sign-in did not go through the provider.

The fix adds `services/auth.SkipTwoFactorForPasswordSignIn(source)` returning
`!source.IsOAuth2() && source.TwoFactorShouldSkip()` and calls it from the password
login and Basic auth paths. OAuth2 callback sign-in continues to skip local 2FA as
intended.

## PoC differential

`run.sh` extracts two real Gitea binaries built from Go source and their static assets:

- **vuln:** `go-gitea/gitea` tag `v28.5.0` (commit `e8593fc0200c32cf9a6511de73fe87d93f8fceb2`)
- **fixed:** the same tree plus upstream commit `04fa0f0383998598ff466812867cba64516678f2`

Each run starts a fresh SQLite-backed Gitea instance and builds the same fixture using
Gitea's real CLI:

1. Create local account `victim` with password `Victim-Passw0rd-2026`.
2. Create an OAuth2 auth source `oauth-skip` with `--skip-local-2fa`.
3. Model pre-existing account state: link `victim` (`login_type=6`,
   `login_source=source_id`) to the OAuth2 source and insert an enrolled WebAuthn
   credential row for the user.

Then `exploit.py` probes both binaries:

| probe | vulnerable v28.5.0 | fixed `04fa0f038399` |
|---|---|---|
| anonymous `GET /api/v1/user` | 401 | 401 |
| Basic auth for `victim` **without** `X-Gitea-OTP` | **200**, returns `victim` JSON | **401**, `basic authorization is not allowed while WebAuthn enrolled` |
| `POST /user/login` with password only | **303 → `/`** (logged in) | **303 → `/user/webauthn`** (2FA challenge) |
| `GET /user/settings` with the resulting cookie | **200** (authenticated session) | **303 → `/user/login?...`** (no session) |

Both vulnerable paths bypass the enrolled WebAuthn factor. `run.sh` exits 0 only when
the full differential passes.

```bash
bash run.sh
```

Expected final lines:

```text
VULNERABLE Gitea v28.5.0: password-only Basic auth and web login both succeeded for a 2FA-enrolled user (no OTP/challenge); web session reached /user/settings.
FIXED 04fa0f038399: Basic auth returned 401 and the password form redirected to the second-factor challenge; no authenticated session was issued.
RESULT: GiteaSesame EXPLOITED
```

## PoC layout

| file | purpose |
|---|---|
| `exploit.py` | Starts real Gitea binaries, sets up the SQLite fixture with Gitea's own CLI, and runs the Basic-auth and password-form probes against both versions. |
| `run.sh` | Extracts the two real binaries and static assets, then invokes `exploit.py`. |
| `vendor/gitea-vuln.gz` | Real Gitea binary built from tag `v28.5.0`. |
| `vendor/gitea-fixed.gz` | Real Gitea binary built from the same tree + `04fa0f038399`. |
| `vendor/gitea-assets.tar.gz` | Gitea `options/`, `templates/`, and `public/` assets required by the dynamic build. |
| `finding.json` | Evidence contract. |

## Threat model and caveats

- **Preconditions:** an administrator must have created an OAuth2 authentication source
  with "Skip local 2FA" enabled; the victim account must belong to that source, have a
  local password, and have WebAuthn/TOTP enrolled. The attacker must know the victim's
  local password (e.g. stolen, leaked, or reused credential) but must not possess the
  second factor. The OAuth2 provider itself is not contacted by this attack.
- The configuration is realistic for deployments that delegate 2FA to an external OAuth2
  identity provider while still leaving local passwords enabled for the same accounts.
  For deployments without a `skip` OAuth2 source and users linked to it, the vulnerable
  branch is not reached.
- CVSS 3.1 6.8 Medium reflects the high attack complexity (specific source policy and
  victim enrollment) and low privileges (attacker already holds a valid password).
  Escalation from stolen password to full account takeover with both API (Basic) and web
  session access is a complete bypass of the explicitly enrolled second factor.
- No public CVE/GHSA was identified for this fix as of 2026-12-28; this is a wildcard
  finding against the upstream fix commit and issue #35426.
