# SslMimic — OpenSSL 4.1.1 AES-CCM split AAD is only partially authenticated (CVE-2026-107495)

| Product (version) | CVSS | CWE |
|---|---|---|
| OpenSSL 4.1.1 (fixed on master by `e1f2d49c2c`, PR #33903, merged 2026-12-23; **unreleased**) | 5.9 MEDIUM — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N` | CWE-345 (insufficient verification of data authenticity) |

**Wildcard target:** `openssl/openssl` — C/C++ CORE_INFRA (TLS/cryptographic library used by Linux, nginx, Apache, OpenSSH and virtually every TLS endpoint; 31,794 GitHub stars).
`python3 drawing_board/prominence.py --wildcard openssl/openssl` returns **PASS** (tier 0 CORE INFRA, language C, 31,794 stars, 11,772 forks, score 74.0 vs threshold 70.0; see "Prominence" below). No tier file was edited.

**Vulnerable source:** tag `openssl-4.1.1` (annotated tag commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, release 2026-12-01), `providers/implementations/ciphers/ciphercommon_ccm.c` and `providers/implementations/include/prov/ciphercommon_ccm.h`.
**Fix:** commit [`e1f2d49c2caeab29ecfd2998f42e29479c46f979`](https://github.com/openssl/openssl/commit/e1f2d49c2caeab29ecfd2998f42e29479c46f979) ("CCM: reject a second AAD or payload update. Fixes CVE-2026-107495", merged to master 2026-12-23, PR [#33903](https://github.com/openssl/openssl/pull/33903)) plus regression test [`e5afbdabe49c693ec7b6548399081fa05a3ec1cb`](https://github.com/openssl/openssl/commit/e5afbdabe49c693ec7b6548399081fa05a3ec1cb). The fix is in master only; no 4.1.x release contains it yet.

## Root cause

AES-CCM's EVP contract is one message-length update, one AAD update, and one payload update. In `ccm_cipher_internal()` (`ciphercommon_ccm.c:389-458` in 4.1.1) there is no state tracking that AAD already happened: `PROV_CCM_CTX` has only `key_set`, `iv_set`, `tag_set` and `len_set` (`ciphercommon_ccm.h:41-44`). Consequently:

```c
/* OpenSSL 4.1.1 — ccm_cipher_internal() */
if (out == NULL) {
    if (in == NULL) {
        if (!ccm_set_iv(ctx, len))      /* line 413: a second length also succeeds */
            goto err;
    } else {
        if (!ctx->len_set && len)       /* line 417 */
            goto err;
        if (!hw->setaad(ctx, in, len))  /* line 419: every AAD call is accepted */
            goto err;
    }
}
```

Each AAD update calls `CRYPTO_ccm128_aad()` again. That function starts from a fresh B0 block for the chunk (`crypto/modes/ccm128.c:77-78`), overwriting the CMAC state from the previous AAD call. The resulting tag therefore authenticates **only the last AAD chunk**; the earlier AAD bytes are silently discarded. A second message-length update, AAD after the payload, and a second payload call were also accepted and produced wrong tags.

The upstream fix adds an `aad_set` bit to `PROV_CCM_CTX`, resets `len_set`/`aad_set` on Init, sets `aad_set` after `setaad()`, and rejects a second AAD, second length, AAD after payload, or second payload with `PROV_R_UPDATE_CALL_OUT_OF_ORDER` (240). The regression test asserts that split AAD either gives the one-shot tag (other AEADs) or is rejected (CCM).

## PoC

`run.sh` extracts the vendored official `openssl-4.1.1.tar.gz`, builds real `libcrypto.a` with `zig cc` (`./Configure linux-x86_64 no-docs no-tests no-shared; make build_libs`), then copies the tree patch-in-place with upstream `e1f2d49c2c` and rebuilds `libcrypto.a`. The same `driver.c` is linked against both libraries:

```bash
bash run.sh
```

Observed results:

```
=== unmodified OpenSSL 4.1.1 ===
OpenSSL runtime=OpenSSL 4.1.1 1 Dec 2026
reference one-shot AAD: ok=1 ct=d6554380... tag=f069b7108a4779c23eb04c08
split AAD encrypt: rc=1 second_aad_rc=1 payload_rc=1 final_rc=1 tag_rc=1
                  tag=96ab163f3569e8c814e0b13f differs_from_oneshot=1
decrypt split AAD: unmodified_ok=1 tampered_first_chunk_ok=1 tampered_second_chunk_ok=0
second length: accepted=1 tag=7e66851f6697e26f3fa36a63 differs_from_oneshot=1
late AAD after payload: accepted=1 tag=480c917c05cfdad2ec29e0a4 differs_from_oneshot=1

=== OpenSSL 4.1.1 + upstream fix e1f2d49c2c ===
split AAD encrypt: first_rc=1 second_aad_rc=0 reject_reason=240 (PROV_R_UPDATE_CALL_OUT_OF_ORDER)
second length: accepted=0 reject_reason=240 (PROV_R_UPDATE_CALL_OUT_OF_ORDER)
late AAD after payload: accepted=0 reject_reason=240 (PROV_R_UPDATE_CALL_OUT_OF_ORDER)
```

The security consequence is shown directly: a ciphertext/tag produced by 4.1.1 with the 32-byte AAD split into two 16-byte updates still decrypts and verifies after flipping a bit in the **first** AAD chunk (`tampered_first_chunk_ok=1`), while flipping the second chunk is detected (`tampered_second_chunk_ok=0`). The first 16 bytes of AAD are therefore unauthenticated. The fixed build rejects the split at the second AAD update, so no tag is produced.

Marker: `SSLMIMIC-CCM-PARTIAL-AAD-AUTH-CONFIRMED`.

## Exploitability / preconditions

- An application must call the EVP update API in an out-of-order or repeated pattern accepted by the bug: AAD split across multiple `EVP_EncryptUpdate`/`EVP_DecryptUpdate` calls (a natural streaming pattern, and the reason the API returns success instead of error), a second message-length update, or AAD after the payload. Integrations that pass length, AAD and payload once in order are unaffected.
- A network attacker able to modify the AAD in transit can then alter the earlier AAD chunk(s) without causing tag-verification failure, defeating the AEAD authentication guarantee for those bytes. The impact depends on what the application puts in AAD (e.g., protocol headers/identity metadata); the library API itself silently mis-authenticates data.
- Fix is unreleased as of OpenSSL 4.1.1; no CVE record was yet available from cveawg, but the upstream commit, PR, and regression test all explicitly name CVE-2026-107495.
- Severity is medium rather than high because exploitation requires the split-AAD calling pattern (`AC:H`); the demonstrated effect is full integrity loss for the earlier AAD bytes (`I:H`).

## Prominence

The initial attempt hit GitHub API rate limiting (HTTP 403); after the quota reset the deterministic gate returned exit 0:

```
target        : openssl/openssl
mode          : WILDCARD (C/C++/Rust/Go/Perl, anti-cheat ON)
tier          : 0 (CORE INFRA — passes by construction)
language      : C  [WILDCARD-GATE]
stars         : 31794      (54.0 pts)
forks         : 11772      (20.0 pts)
last activity : 2026-12-25T17:25:16Z
archived/fork/template: False/False/False
SCORE         : 74.0  (threshold 70.0)
VERDICT: PASS — core infrastructure (prominence by construction)
```

`prominence_tiers.json` was not modified.
