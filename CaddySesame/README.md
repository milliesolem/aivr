# CaddySesame — wildcard mTLS `client_auth` bypass on a more-specific site (Caddy v2.11.9)

| | |
|---|---|
| Product + version | **Caddy** v2.11.9 (latest release) — `github.com/caddyserver/caddy`, tag v2.11.9 dereferences to commit `0d98caea58f794f88e709b1bef2880996a471bca` |
| CVSS | **7.5 High** — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| CWE | **CWE-287** (Improper Authentication) / **CWE-306** (Missing Authentication for Critical Function) / **CWE-295** (Improper Certificate Validation) |
| Fix | `ee4ddba65396ab05cf9490b0602c315afc1f726f` — *"httpcaddyfile: preserve wildcard client auth unless explicitly disabled (#8237)"*, merged 2026-12-31, **unreleased** after v2.11.9 |

## The bug

A very common Caddy layout protects a whole domain with mutual TLS on a wildcard
site, while routing more-specific subdomains with their own site blocks:

```caddyfile
*.example.com {
    tls /path/wild.crt /path/wild.key {
        client_auth {
            mode require_and_verify
            trust_pool file /path/ca.pem
        }
    }
    respond "wildcard-ok" 200
}

test.example.com {
    respond "mTLS-PROTECTED-PANEL" 200
}
```

The intent is that `test.example.com` inherits the wildcard TLS connection policy
(including its client-certificate requirement) while serving its own route. In
Caddy v2.11.9 it does not.

`caddyconfig/httpcaddyfile/httptype.go` (v2.11.9, commit `0d98caea`):

```go
// lines 849-866: a site block with no TLS connection policy of its own
// gets an "empty" policy hoisted for its specific hostname
} else if specificHosts := slices.DeleteFunc(
    slices.Clone(hosts),
    func(h string) bool { return h == "" || strings.Contains(h, "*") },
); len(specificHosts) > 0 {
    // site blocks with no TLS connection policy of their own may
    // still need an empty policy hoisted above a wildcard policy
    // that requires client authentication, or that requirement
    // would apply to their more specific hostnames too - see the
    // hoisting loop below and issue #7860
    slices.Sort(specificHosts)
    emptyConnPolicies = append(emptyConnPolicies, &caddytls.ConnectionPolicy{
        MatchersRaw: caddy.ModuleMap{
            "sni": caddyconfig.JSON(specificHosts, warnings),
        },
    })
}
```

The hoisting loop then sees that `test.example.com` is covered by the wildcard
`*.example.com` policy, copies that wildcard policy and **deletes only the client
authentication** before inserting the copy ahead of it:

```go
// lines 1083-1094
for i, hosts := range slices.Backward(shieldedHosts) {
    if len(hosts) == 0 { continue }
    slices.Sort(hosts)
    shield := *srv.TLSConnPolicies[i]
    shield.ClientAuthentication = nil          // <-- bypass
    shield.MatchersRaw = caddy.ModuleMap{
        "sni": caddyconfig.JSON(slices.Compact(hosts), warnings),
    }
    srv.TLSConnPolicies = slices.Insert(srv.TLSConnPolicies, i, &shield)
}
```

TLS connection policies are first-match. Consequently, for SNI `test.example.com`
the stripped shield matches first and the wildcard policy requiring
`require_and_verify` is never reached. The real result from `caddy adapt` on
v2.11.9 is:

```
policy[0] sni=test.example.com  client_authentication=None
policy[1] sni=*.example.com     client_authentication=require_and_verify
policy[2] catch-all
```

The fix (`ee4ddba`, PR #8237) deletes the `specificHosts` branch and only creates a
shielding policy when the specific site explicitly configures
`client_auth { mode off }` (parsed in `builtins.go` as a non-nil but empty
`ClientAuthentication`, distinctly from "unspecified"). With the fix, the wildcard
policy is first and applies to the more-specific hostname:

```
policy[0] sni=*.example.com     client_authentication=require_and_verify
policy[1] catch-all
```

## The exploit (real end-to-end)

`exploit.py` builds the openssl CA/client/wildcard certs, adapts the Caddyfile with
each real `cmd/caddy` binary, starts both as real TLS servers, and drives them with
a Python TLS client:

| SNI / client cert | vulnerable v2.11.9 (`0d98caea`) | fixed `ee4ddba` |
|---|---|---|
| `test.example.com`, **NO client cert** | **HTTP 200 `mTLS-PROTECTED-PANEL`** (mTLS bypass) | TLS alert `certificate_required` |
| `test.example.com`, valid client cert | HTTP 200 `mTLS-PROTECTED-PANEL` | HTTP 200 `mTLS-PROTECTED-PANEL` |
| `foo.example.com` (wildcard only), no cert | TLS alert `certificate_required` | TLS alert `certificate_required` |
| `foo.example.com` (wildcard only), valid cert | HTTP 200 `wildcard-ok` | HTTP 200 `wildcard-ok` |

The adapt output itself is also asserted: vulnerable has 3 connection policies with
the no-client-auth `test.example.com` shield first, fixed has 2 policies with the
wildcard `require_and_verify` policy first.

## Run it

```
bash run.sh
```

`run.sh` uses the cached real Caddy binaries under `/home/millie/tmp/caddymtls`
(built by `build.sh` on first use; the fixed binary requires the cached Go 1.27
toolchain). `exploit.py` generates ephemeral certificates in a temp directory,
starts both real Caddy binaries on free localhost ports, drives the TLS requests,
and prints `RESULT: CaddySesame EXPLOITED` on success. It needs no network when the
binaries are cached.

## Threat model / scope

* **Precondition:** a Caddyfile with a wildcard site that requires client
  authentication and a more-specific site below that wildcard that has no TLS
  connection settings of its own (the normal way to route a subdomain while
  inheriting the wildcard certificate).
* **Impact:** an unauthenticated network client reaches the more-specific host's
  routes without presenting a client certificate, bypassing the wildcard mTLS
  access control. The wildcard-only host is still protected; only hosts with a
  more-specific site block are exposed.
* **Unauthenticated, remote, deterministic:** a single TLS connection with SNI set
  to the specific hostname, no client certificate.
* **Honest G2 note:** Caddy v2.11.6 release notes documented that a wildcard
  `client_auth` no longer applied to more specific host blocks (introduced by PR
  #7920). The reporter of public issue #8232 argued this silently exposed
  previously secure configurations; maintainers accepted the regression and merged
  fix PR #8237 on 2026-12-31, restoring inheritance unless the specific site
  explicitly sets `client_auth { mode off }`. The fix is unreleased after the
  latest tag v2.11.9, and the PoC uses the exact Caddyfile shape from #8232.
* **Prominence:** Caddy is a widely deployed Go web server (`caddyserver/caddy`).
  `python3 drawing_board/prominence.py --wildcard caddyserver/caddy` passed with
  score **78.9** (≥ 70 floor, Go, active, not archived/forked) on 2026-12-31.

## References

* Fix: `ee4ddba65396ab05cf9490b0602c315afc1f726f` / PR #8237
* Public issue: caddyserver/caddy#8232 — *"v2.11.6 silently disables client
  authentication on subdomains that previously inherited it"*
* Regression introduced by PR #7920 (v2.11.6)
* Upstream regression test: `TestWildcardClientAuthenticationInheritance` in
  `caddyconfig/httpcaddyfile/httptype_test.go`, added by the fix commit
