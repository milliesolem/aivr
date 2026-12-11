# SingWormhole — sing-box external-UI ZIP extraction path traversal (Zip Slip, CWE-22)

A **Zip-Slip path traversal** in the external-dashboard downloader of
[sing-box](https://github.com/SagerNet/sing-box) (Go). When sing-box downloads and
extracts the external UI ZIP, entry names are joined onto the configured
`external_ui` directory **without a confinement check**. A ZIP served by a
compromised / attacker-influenced UI source can therefore write files anywhere the
sing-box process can write — including `~/.ssh/authorized_keys` or a cron
directory — which yields code execution as the sing-box user (commonly **root**
in TUN / transparent-proxy mode).

The fix landed on `master` on **2026-12-07** (`e001d60a`) but is in **no published
tag** — neither the current stable **v1.14.8** (2026-12-06) nor the newest
`v1.15.0-alpha.17` pre-release contains it. Every released sing-box is vulnerable.

| | |
|---|---|
| **Product / version** | sing-box **v1.14.8** (latest stable, 2026-12-06) and all earlier releases; `master` before `e001d60` |
| **CVSS / severity** | 8.1 High — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| **CWE** | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory — "Path Traversal") |
| **Fix commit** | [`e001d60a5b8aa71f5ea55d258a26c79ba29cf4fa`](https://github.com/SagerNet/sing-box/commit/e001d60a5b8aa71f5ea55d258a26c79ba29cf4fa) — *"Fix external UI ZIP extraction path traversal and root-file panic"* |
| **Vulnerable code** | `experimental/clashapi/server_resources.go:113` and `:119` in `downloadZIP()` |
| **Critical op** | `savePath := filepath.Join(saveDirectory, pathElements[len(pathElements)-1])` then `filemanager.Create(savePath)` (`:129`) |

## Vulnerable code (v1.14.8, verbatim)

```go
trimDir := zipIsInSingleDirectory(reader.File)
for _, file := range reader.File {
    if file.FileInfo().IsDir() {
        continue
    }
    pathElements := strings.Split(file.Name, "/")
    if trimDir {
        pathElements = pathElements[1:]
    }
    saveDirectory := output
    if len(pathElements) > 1 {
        // :113 — filepath.Join *cleans* ".." but does NOT confine it.
        saveDirectory = filepath.Join(saveDirectory, filepath.Join(pathElements[:len(pathElements)-1]...))
    }
    err = filemanager.MkdirAll(s.ctx, saveDirectory, 0o755)
    ...
    // :119 — attacker-controlled last component appended to the escaped dir.
    savePath := filepath.Join(saveDirectory, pathElements[len(pathElements)-1])
    err = downloadZIPEntry(s.ctx, file, savePath) // filemanager.Create(savePath)
}
```

`filepath.Join("…/ui", "../../.ssh")` resolves to the *parent of the UI root*, and
`savePath` is then created with `os.Create`. Nothing verifies the result stays
under `output`.

## Trigger path

1. `option.ExperimentalOptions.ExternalUI` is set (the Clash-API dashboard
   directory — common) and `external_controller` is configured. At startup
   `Server.Start` calls `checkAndDownloadExternalUI()` (`server.go:155`); if the
   directory exists and is empty (`server_resources.go:30-43`) it downloads the
   ZIP from `external_ui_download_url` (default:
   `https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip`) and runs
   `downloadZIP`.
2. The authenticated `POST /upgrade/ui` route (`api_meta_upgrade.go:14`, mounted
   at `api_meta.go:33`) re-downloads the configured `external_ui_download_url`.
   It is behind `authentication(options.Secret)`, returns 404 when `externalUI`
   is empty, and does **not** accept an attacker-supplied ZIP body — so it does
   not widen the trust boundary; the startup auto-download is the sufficient
   trigger.
3. The fetched archive is fed directly to `downloadZIP(body, s.externalUI)`.

An attacker who controls the UI archive source — a compromised upstream UI repo, a
mirror, or an operator-configured plaintext-HTTP `external_ui_download_url` on a
hostile/MITM'd network — supplies a ZIP containing `../../.ssh/authorized_keys`
(plus any benign second entry so `zipIsInSingleDirectory` returns false). The file
is written outside the UI directory.

## Exploit chain

```
attacker-controlled ZIP ──► downloadExternalUI() ──► downloadZIP()
   entry "../../.ssh/authorized_keys"
        │  strings.Split → ["..","..",".ssh","authorized_keys"]
        │  saveDirectory = filepath.Join(output, "../../.ssh")   = <parent-of-ui>/.ssh
        │  savePath      = <parent-of-ui>/.ssh/authorized_keys
        ▼
   filemanager.Create(savePath) writes attacker's SSH key outside external_ui
        ▼
   next SSH login as the sing-box user (root in TUN mode) → code execution
```

## PoC design (real code, not a re-implementation)

`clashapi/server_resources_vuln.go` is the **verbatim** v1.14.8
`experimental/clashapi/server_resources.go` — the only textual change is the
import block, which points at tiny local shims (`filemanager`, `common`,
`exceptions`, `adapter`, `constant`, `metadata`, `ntp`) so the package compiles
without sing-box's full dependency tree. The `filemanager` shim omits
`BasePath`/ownership handling; because the harness passes an absolute `output`,
the real `BasePath` is a no-op and `os.Create` behaves identically. `clashapi/server_resources_fixed.go` is
the same file with upstream `e001d60` applied. `clashapi/harness.go` supplies a
minimal `Server` carrying only the fields the file references and exposes
`RunExploit(reader, output)`, which calls the real `downloadZIP`.

`run.sh` builds both variants (`-tags vuln` / `-tags fixed`), feeds each the same
hostile ZIP produced by `make_zip.py`, and checks:

* **vulnerable (v1.14.8)** — `../../.ssh/authorized_keys` is created *outside*
  `external_ui` and contains the marker → prints `SINGWORMHOLE-PWNED`.
* **fixed (e001d60)** — `filepath.IsLocal("../../.ssh/authorized_keys")` is false,
  so `downloadZIP` returns `invalid external UI archive entry` and nothing is
  written outside the root.

## Run

```bash
cd poc/SingWormhole
bash run.sh          # exit 0 == vulnerable escape reproduced AND fixed build blocks it
```

Expected (abridged):

```
=== [3/4] VULNERABLE extraction (external_ui = $WORK/vulnroot/box/ui) ===
extraction completed without error
    escaped file written OUTSIDE external_ui -> …/vulnroot/.ssh/authorized_keys
    contents: ssh-ed25519 AAAA… SINGWORMHOLE-PWNED attacker@example
=== [4/4] FIXED extraction (external_ui = $WORK/fixedroot/box/ui) ===
extraction returned error: invalid external UI archive entry: ../../.ssh/authorized_keys
    traversal blocked: no file written outside external_ui
SINGWORMHOLE-PWNED: vulnerable sing-box v1.14.8 downloadZIP wrote a hostile …
```

## Exploitability assessment / honest threat model

**Preconditions.** (a) `external_ui` is configured and the directory is empty on
first start (auto-download, `external_controller` set) **or** an authenticated caller can trigger `POST /upgrade/ui`; (b) the
external-UI ZIP is fetched from a source the attacker controls or can tamper with;
(c) the process can write to the chosen target path (sing-box frequently runs as
root for TUN/transparent proxy, so `~root/.ssh` and `/etc` are in reach).

**Why `AC:H`.** The default download URL is `https://github.com/...` and the client
validates TLS against the configured root pool, so a purely remote attacker cannot
inject the archive without controlling the upstream repository, an operator-set
`http://` mirror, or the network/TLS. The primitive is a supply-chain / MITM →
RCE chain, not an unauthenticated drive-by.

**Three ways this might NOT work (and how each was checked):**

1. *`external_ui` directory is non-empty → download skipped.* `checkAndDownloadExternalUI`
   only downloads when `len(entries) == 0`, but a fresh install's UI dir is empty
   and the authenticated `POST /upgrade/ui` route can re-trigger the download
   (`external_ui_download_url` only), so the path is reachable.
2. *`trimDir` strips our leading `..`.* `zipIsInSingleDirectory` returns true only
   when every entry shares one top-level component. Our archive includes
   `web/index.html`, so the malicious `..` top component differs and `trimDir` is
   false. (An attacker fully controls the ZIP and can always add a decoy entry.)
3. *Write lands somewhere harmless.* The PoC uses `../../.ssh/authorized_keys`
   under a controlled root and asserts the file is created **outside** `external_ui`;
   in production the same primitive targets `~/.ssh/authorized_keys` or cron. If the
   process is unprivileged and the target unwritable, impact drops to writing within
   the user's own tree — hence the realistic worst case is RCE when run as root,
   which is the common TUN deployment.

**Secondary bug fixed in the same commit (DoS).** `zipIsInSingleDirectory` treated a
single root-level file (e.g. `index.html`) as a valid single directory; `trimDir`
then made `pathElements` empty and `pathElements[len(pathElements)-1]` panicked
(index out of range). The `e001d60` change to `len(pathElements) < 2` fixes that
crash.

**Novelty / disclosure.** No CVE/GHSA is assigned. The fix is public on `master`
(commit message "Fix external UI ZIP extraction path traversal and root-file
panic", 2026-12-07) but not in any stable or alpha tag; this is a live 0-day for
every released sing-box.
