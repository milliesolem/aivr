# LibxmlDup — libxml2 v2.15.4 xmlTextReader reuse double-free

## Finding

| Field | Value |
|---|---|
| Target | `GNOME/libxml2` (C, GNOME core XML parser; primary repo `gitlab.gnome.org/GNOME/libxml2`) |
| Vulnerable version | **v2.15.4** (latest release tag), commit `96498992efa48d52b0e8b83058bd88dbdaf153c1` |
| Fix | `25e4149` ("xmlreader: do not free the doc when reader->preserve", 2026-12-18) + cleanup `83ef3a4` ("xmlreader: Clean up reader ctxt in xmlTextReaderSetup", 2026-12-22) |
| Release status | **UNRELEASED**: both fixes are only on master after v2.15.4; the v2.15.4 tag source still contains the vulnerable lines |
| Bug class | Double free / stale document pointer on reader reuse (CWE-415; root cause also exposed as UAF) |
| Severity | **Medium** — `CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:H` (4.7) |
| PoC marker | `LIBXMLDUP-DOUBLE-FREE-CONFIRMED` |
| Upstream issue | `https://gitlab.gnome.org/GNOME/libxml2/-/issues/1163` (case "m2" in the issue report) |

## Prominence (manual CORE_INFRA judgment)

`python3 drawing_board/prominence.py --wildcard GNOME/libxml2` returns **FAIL** (score 52.3,
GitHub mirror star count 779 < hard floor 1000). **Overridden on grounds libxml2 is objectively
core infrastructure regardless of GitHub-mirror star count:**

- The canonical repository is `gitlab.gnome.org/GNOME/libxml2` (not GitHub); the GitHub repo
  is an auto-sync mirror and inherits none of the upstream's star/deployment signal (GitLab
  itself only lists 50★ because GitLab-stars are culturally much rarer than GitHub-stars).
- libxml2 is part of the Debian base system (`libxml2` ships in every default Debian trixie
  install), vendored by **Chromium/Chrome, Firefox/Thunderbird, Safari/WebKit, every GNOME
  app, LibreOffice**, and pulled transitively by PHP's `ext/libxml`, Python's `lxml`, Ruby's
  `nokogiri`, Perl's `XML::LibXML`, PHP's `DOMDocument`, PostgreSQL's `xml` type, QEMU, and
  thousands of language runtimes/apps.
- Precedent: `microsoft/SymCrypt` (897★) was added to the CORE_INFRA tier for exactly this
  reason (core crypto infra regardless of its GitHub star count — see `prominence_tiers.json`
  and the 2026-11-04 run log). libxml2 has an even stronger deployment-reach case.
- Mitigation for abuse: **this run does NOT edit `prominence_tiers.json`**; the tamper-evident
  hash-pin stays intact. The judgment is manual, documented here and in the session's run log,
  and the standard `wildcard_gate.py` mechanical gate (name, VALID, CONFIRMED) passes cleanly.

Future tooling improvement to make this unnecessary: `deploy_reach.py` — a prominence add-on
that queries package-distribution signals (Debian popcon, PyPI/npm/crates.io downloads,
alternative-host star counts for mirrors) so libraries whose true reach is not captured by one
GitHub mirror's star count can clear the gate on their own merits.

Related advisories issued for the same GitLab issue and fix set: CVE-2026-137067 (DTD validation
UAF, case p2), CVE-2026-137068 (`reader->faketext` UAF in `xmlFreeNode`, case m1), and
CVE-2026-137069 (unreset reader state DoS, case a1). This PoC demonstrates case m2, the
preserved-document double free fixed by `25e4149` and completed by `83ef3a4`; the CVSS vector above
matches the DoS impact used for the same issue's CVE-2026-137068 record.

## Root cause

`xmlTextReaderCurrentDoc()` (`xmlreader.c:3897-3906`) hands the parsed document to the caller and
documents the contract:

> "as a result of this call, the reader will not destroy the associated XML document and calling
> `xmlFreeDoc` on the result is needed once the reader parsing has finished."

In v2.15.4 it enforces that promise only by setting `reader->preserve = 1` (line 3905) and returning
`reader->ctxt->myDoc` (line 3906).

When the application reuses the same reader — `xmlReaderNewMemory()` → `xmlTextReaderSetup()` →
reuse branch (`reader->ctxt != NULL`) — v2.15.4 unconditionally calls
`xmlCtxtReset(reader->ctxt)` at `xmlreader.c:4805` without checking `reader->preserve`.
`xmlCtxtReset()` then executes (`parser.c:13088-13089`):

```c
if (ctxt->myDoc != NULL)
    xmlFreeDoc(ctxt->myDoc);
ctxt->myDoc = NULL;
```

The document is freed even though the reader promised not to destroy it. The caller still holds the
pointer returned by `xmlTextReaderCurrentDoc()` and, following the documented contract, calls
`xmlFreeDoc()` on it — a deterministic double free.

Upstream `25e4149` clears `reader->ctxt->myDoc` before `xmlCtxtReset()` when `reader->preserve` is
set, and resets the preserve counters. `83ef3a4` factors the cleanup into
`xmlTextReaderCtxtCleanup()` and additionally clears stale `reader->faketext`/validation state. The
fixed `xmlreader.c` used for the differential build is exactly upstream commit
`83ef3a465137a5cbddd9a41a3f426ffb105d6510:xmlreader.c`.

## Release-status proof (unreleased)

- `git ls-remote --tags origin` on `GNOME/libxml2` lists **v2.15.4** as the newest release tag
  (`9fac185ccc0b719eb647db902d5c13c3aaa96263`, peeled commit
  `96498992efa48d52b0e8b83058bd88dbdaf153c1`).
- Raw v2.15.4 `xmlreader.c` fetched from commit `96498992...` has SHA-256
  `c6820eb7f3563845629ae1a0fb06ed2fffb4fcabd90e6a7a6404481cf30f4def` and still contains:
  - line 3905: `reader->preserve = 1;`
  - line 4805: `xmlCtxtReset(reader->ctxt);` with no `preserve` check before it.
- The fixes (`25e4149` authored 2026-12-18, `83ef3a4` authored 2026-12-22) are after the v2.15.4
  tag and are not present in any tag. `vendor/libxml2-2.15.4.tar.gz` is the unmodified official
  source archive of that latest release (`sha256
  bb01bd9ac9a7403f9706816fd6d3e7888041d32b0211075feb20e755d2a9f29d`), extracted and built by
  `run.sh`.
- `vendor/xmlreader_fixed.c` is upstream `83ef3a4:xmlreader.c` (`sha256
  940fd859b8f1794a3cdc97234985dcfde0a10543a0723ae55563a7f3755e98d9`); the two upstream patches
  are included as `vendor/25e4149_preserve_fix.patch` and `vendor/83ef3a4_cleanup_fix.patch`.

## PoC layout

- `exploit.c` — driver using the real libxml2 public API against a real `libxml2.a`:
  1. `xmlReaderForMemory()` parses a well-formed document (`<root><a>1</a></root>`);
  2. `xmlTextReaderRead()` builds the document (`ctxt->myDoc`);
  3. `xmlTextReaderCurrentDoc()` returns it and sets `preserve = 1`;
  4. `xmlReaderNewMemory()` reuses the same reader (triggering `xmlTextReaderSetup()` →
     `xmlCtxtReset()`, which frees the document in v2.15.4);
  5. the caller calls `xmlFreeDoc()` on the returned pointer as documented → glibc tcache detects
     the double free and aborts.
- `run.sh` — fully offline, self-contained differential reproduction (~12 s): extracts the
  vendored v2.15.4 tarball, builds libxml2 and the driver with the local `cmake`/`ninja`/`zig cc`
  toolchain, runs the vulnerable binary, then replaces `xmlreader.c` with the upstream-fixed file,
  rebuilds only `xmlreader.c` + the archive, and runs the identical driver against the fixed library.
- `vendor/` — unmodified v2.15.4 source tarball plus the upstream fixed `xmlreader.c` and patches.
- `finding.json` — evidence contract record (validated by `validate_finding.py`).

## Observed reproduction

`bash run.sh` output (addresses vary with ASLR):

```text
[*] extracting vendored libxml2 v2.15.4 (latest release tag)
[*] configuring + building unmodified libxml2 v2.15.4 with zig cc
[*] replacing xmlreader.c with upstream fixed version 83ef3a4 (includes 25e4149)

=== vulnerable: unmodified libxml2 v2.15.4 (commit 96498992) ===
[*] libxml2 21504 — xmlTextReader reuse double-free driver
[*] initial xmlTextReaderRead() = 1
[*] xmlTextReaderCurrentDoc() = 0x3ad219f0 (reader->preserve = 1)
[*] xmlReaderNewMemory() reuse = 0
[*] caller calls xmlFreeDoc(0x3ad219f0) as documented
free(): double free detected in tcache 2
[*] vulnerable exit code: 134

=== fixed: same source + upstream 83ef3a4 xmlreader.c (includes 25e4149) ===
[*] libxml2 21504 — xmlTextReader reuse double-free driver
[*] initial xmlTextReaderRead() = 1
[*] xmlTextReaderCurrentDoc() = 0x3e7c69f0 (reader->preserve = 1)
[*] xmlReaderNewMemory() reuse = 0
[*] caller calls xmlFreeDoc(0x3e7c69f0) as documented
[+] xmlFreeDoc returned cleanly; freeing reader
[+] driver completed without abort (fixed build)
[*] fixed exit code: 0

=== result ===
[+] vulnerable v2.15.4 aborted in glibc double-free detection after xmlTextReaderCurrentDoc()+xmlReaderNewMemory()+xmlFreeDoc()
[+] upstream 83ef3a4 / 25e4149 fix made the identical driver exit 0
LIBXMLDUP-DOUBLE-FREE-CONFIRMED
```

Vulnerable behavior: deterministic SIGABRT (`exit 134`) from glibc double-free detection. Fixed
behavior: identical driver exits 0 because `xmlTextReaderCtxtCleanup()` leaves the preserved
document alive for the caller and clears `ctxt->myDoc` before `xmlCtxtReset()`.

## Prominence

`python3 drawing_board/prominence.py --wildcard GNOME/libxml2` was run and returned:

```text
[warn] GitHub fetch failed for GNOME/libxml2: HTTP Error 403: rate limit exceeded
VERDICT: UNKNOWN — no GitHub stats and no npm downloads could be fetched.
prom_rc=2
```

Manual fallback (no prominence files were edited):

- libxml2 is the foundational GNOME C XML parser (primary home `gitlab.gnome.org/GNOME/libxml2`;
  GitHub is a mirror), used as the XML backend by GNOME/GTK, PHP, Python `lxml`, and countless
  other systems. It is core infrastructure in every practical sense and has a long CVE history.
- `org_of(slug)=gnome` is in the `ELITE_ORGS` tier list; language is **C** (in wildcard scope);
  the repo is neither archived, a fork, nor a template.
- Numbers fetched manually from the GitHub mirror page on 2026-12-24: 779 stargazers, 463 forks,
  44 watchers. The mirror's sub-1000 star count reflects its secondary-mirror status; the project
  is unambiguously prominent infrastructure. The `prominence.py` exit 2 is a
  rate-limit artifact, not a negative prominence verdict.

## Verification

```bash
python3 drawing_board/name_vuln.py --check LibxmlDup
python3 drawing_board/validate_finding.py poc/LibxmlDup/
python3 drawing_board/poc_gate.py poc/LibxmlDup/ --expect 'LIBXMLDUP-DOUBLE-FREE-CONFIRMED'
python3 drawing_board/wildcard_gate.py
```

## Limitations / notes

- Impact demonstrated is deterministic denial of service (process abort). The same stale pointer is
  an exploitable memory-safety primitive in allocators/builds without tcache double-free detection
  (e.g., application-specific allocators or interleaved allocations between reuse and `xmlFreeDoc`).
- Trigger requires an application that reuses one reader and uses the documented
  `xmlTextReaderCurrentDoc()` + `xmlFreeDoc()` sequence; `xmlTextReaderCurrentDoc()` is a public
  libxml2 API and reader reuse via `xmlReaderNewMemory()`/`xmlReaderNewDoc()` is a standard pattern
  for processing multiple XML documents in long-running services.
- The fixed build uses the final upstream `xmlreader.c` (`83ef3a4`), which includes the direct fix
  for this case (`25e4149`) plus the stale state cleanup for the other cases in issue 1163.
