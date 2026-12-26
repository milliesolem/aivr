// CVE-2026-107495 — OpenSSL 4.1.1 AES-CCM accepts out-of-order Update calls
// and authenticates only the last AAD chunk.
//
// CCM takes the message length, the AAD and the payload in one EVP_*Update
// call each. In OpenSSL 4.1.1 ccm_cipher_internal() does not track whether AAD
// has already been supplied (PROV_CCM_CTX has no aad_set flag), so a split AAD
// calls CRYPTO_ccm128_aad() twice: each call overwrites the CMAC state with its
// own B0 block, so only the final AAD chunk contributes to the tag. A second
// message length or AAD after the payload is likewise accepted.
//
// Upstream fix e1f2d49c2caeab29ecfd2998f42e29479c46f979 (PR #33903) tracks
// len_set/aad_set/tag_set and rejects those calls with
// PROV_R_UPDATE_CALL_OUT_OF_ORDER (240).
//
// This driver is compiled twice by run.sh: against the unmodified OpenSSL
// 4.1.1 release and against the same tree with the upstream fix applied.
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/proverr.h>

#define AAD_LEN 32
#define PT_LEN  32
#define TAG_LEN 12

static unsigned char key[16], iv[12], aad[AAD_LEN], pt[PT_LEN];

static void hex(const unsigned char *b, int n)
{
    int i;
    for (i = 0; i < n; i++)
        printf("%02x", b[i]);
}

static int drain_error_reason(void)
{
    unsigned long e;
    int first = 0, r;

    while ((e = ERR_get_error()) != 0) {
        r = (int)ERR_GET_REASON(e);
        if (r == PROV_R_UPDATE_CALL_OUT_OF_ORDER)
            return r;
        if (first == 0)
            first = r;
    }
    return first;
}

static int get_tag(EVP_CIPHER_CTX *ctx, unsigned char *tag)
{
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
                                                  tag, TAG_LEN);
    params[1] = OSSL_PARAM_construct_end();
    return EVP_CIPHER_CTX_get_params(ctx, params) == 1;
}

// Reference RFC 3610 CCM encryption: length, all AAD, then payload, one call each.
static int encrypt_reference(unsigned char *ct, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int l = 0, n = 0, ok = 0;

    if (ctx == NULL)
        return 0;
    ERR_clear_error();
    if (EVP_EncryptInit_ex2(ctx, EVP_aes_128_ccm(), key, iv, NULL)
        && EVP_EncryptUpdate(ctx, NULL, &l, NULL, PT_LEN)
        && EVP_EncryptUpdate(ctx, NULL, &l, aad, AAD_LEN)
        && EVP_EncryptUpdate(ctx, ct, &l, pt, PT_LEN)) {
        n = l;
        if (EVP_EncryptFinal_ex(ctx, ct + n, &l))
            ok = get_tag(ctx, tag);
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

struct split_result {
    int first_rc, second_rc, payload_rc, final_rc, tag_rc;
    int err_reason;
    unsigned char ct[PT_LEN + 16];
    unsigned char tag[TAG_LEN];
};

// Encrypt with AAD split across two EVP_EncryptUpdate calls.
static void encrypt_split_aad(const unsigned char *a1, const unsigned char *a2,
                              struct split_result *r)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int l = 0, n = 0;

    memset(r, 0, sizeof(*r));
    ERR_clear_error();
    if (!EVP_EncryptInit_ex2(ctx, EVP_aes_128_ccm(), key, iv, NULL)) {
        r->err_reason = drain_error_reason();
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    if (!EVP_EncryptUpdate(ctx, NULL, &l, NULL, PT_LEN)) {
        r->err_reason = drain_error_reason();
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    r->first_rc = EVP_EncryptUpdate(ctx, NULL, &l, a1, AAD_LEN / 2);
    ERR_clear_error();
    r->second_rc = EVP_EncryptUpdate(ctx, NULL, &l, a2, AAD_LEN / 2);
    if (!r->second_rc) {
        r->err_reason = drain_error_reason();
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    r->payload_rc = EVP_EncryptUpdate(ctx, r->ct, &l, pt, PT_LEN);
    n = l;
    if (!r->payload_rc) {
        r->err_reason = drain_error_reason();
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    r->final_rc = EVP_EncryptFinal_ex(ctx, r->ct + n, &l);
    if (r->final_rc)
        r->tag_rc = get_tag(ctx, r->tag);
    EVP_CIPHER_CTX_free(ctx);
}

struct verify_result {
    int first_rc, second_rc, payload_rc, final_rc;
    int err_reason;
    int plaintext_matches;
};

// Decrypt split-AAD ciphertext with a possibly tampered AAD chunk.
static void decrypt_split_aad(const unsigned char *ct,
                              const unsigned char *tag,
                              const unsigned char *a1, const unsigned char *a2,
                              struct verify_result *v)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char out[PT_LEN + 16];
    int l = 0, n = 0;

    memset(v, 0, sizeof(*v));
    ERR_clear_error();
    if (!EVP_DecryptInit_ex2(ctx, EVP_aes_128_ccm(), key, iv, NULL)
        || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, TAG_LEN,
                               (void *)tag) != 1
        || !EVP_DecryptUpdate(ctx, NULL, &l, NULL, PT_LEN)) {
        v->err_reason = drain_error_reason();
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    v->first_rc = EVP_DecryptUpdate(ctx, NULL, &l, a1, AAD_LEN / 2);
    ERR_clear_error();
    v->second_rc = EVP_DecryptUpdate(ctx, NULL, &l, a2, AAD_LEN / 2);
    if (!v->second_rc) {
        v->err_reason = drain_error_reason();
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    v->payload_rc = EVP_DecryptUpdate(ctx, out, &l, ct, PT_LEN);
    n = l;
    if (v->payload_rc) {
        v->final_rc = EVP_DecryptFinal_ex(ctx, out + n, &l);
        v->plaintext_matches = v->final_rc && n == PT_LEN
                               && memcmp(out, pt, PT_LEN) == 0;
    }
    if (!v->payload_rc || !v->final_rc)
        v->err_reason = drain_error_reason();
    EVP_CIPHER_CTX_free(ctx);
}

struct extra_result {
    int second_rc, payload_rc, final_rc, tag_rc, err_reason;
    unsigned char ct[PT_LEN + 16];
    unsigned char tag[TAG_LEN];
};

// A second message-length Update after AAD.
static void encrypt_second_length(struct extra_result *r)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int l = 0, n = 0;

    memset(r, 0, sizeof(*r));
    ERR_clear_error();
    if (!EVP_EncryptInit_ex2(ctx, EVP_aes_128_ccm(), key, iv, NULL)
        || !EVP_EncryptUpdate(ctx, NULL, &l, NULL, PT_LEN)
        || !EVP_EncryptUpdate(ctx, NULL, &l, aad, AAD_LEN)) {
        r->err_reason = drain_error_reason();
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    r->second_rc = EVP_EncryptUpdate(ctx, NULL, &l, NULL, PT_LEN);
    if (!r->second_rc) {
        r->err_reason = drain_error_reason();
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    r->payload_rc = EVP_EncryptUpdate(ctx, r->ct, &l, pt, PT_LEN);
    n = l;
    if (r->payload_rc) {
        r->final_rc = EVP_EncryptFinal_ex(ctx, r->ct + n, &l);
        if (r->final_rc)
            r->tag_rc = get_tag(ctx, r->tag);
    }
    EVP_CIPHER_CTX_free(ctx);
}

// AAD supplied after the payload.
static void encrypt_late_aad(struct extra_result *r)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int l = 0, n = 0;

    memset(r, 0, sizeof(*r));
    ERR_clear_error();
    if (!EVP_EncryptInit_ex2(ctx, EVP_aes_128_ccm(), key, iv, NULL)
        || !EVP_EncryptUpdate(ctx, NULL, &l, NULL, PT_LEN)) {
        r->err_reason = drain_error_reason();
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    r->payload_rc = EVP_EncryptUpdate(ctx, r->ct, &l, pt, PT_LEN);
    n = l;
    if (!r->payload_rc) {
        r->err_reason = drain_error_reason();
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    r->second_rc = EVP_EncryptUpdate(ctx, NULL, &l, aad, AAD_LEN);
    if (!r->second_rc) {
        r->err_reason = drain_error_reason();
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    r->final_rc = EVP_EncryptFinal_ex(ctx, r->ct + n, &l);
    if (r->final_rc)
        r->tag_rc = get_tag(ctx, r->tag);
    EVP_CIPHER_CTX_free(ctx);
}

int main(void)
{
    unsigned char ref_ct[PT_LEN + 16], ref_tag[TAG_LEN];
    struct split_result vuln;
    struct verify_result v_good, v_bad_a1, v_bad_a2;
    struct extra_result len2, late;
    unsigned char bad_a1[AAD_LEN / 2], bad_a2[AAD_LEN / 2];
    int i, ref_ok, tag_diff, len2_diff, late_diff;

    for (i = 0; i < 16; i++)
        key[i] = (unsigned char)(0xC0 + i);
    for (i = 0; i < 12; i++)
        iv[i] = (unsigned char)(0xD0 + i);
    for (i = 0; i < AAD_LEN; i++)
        aad[i] = (unsigned char)(0x30 + i);
    for (i = 0; i < PT_LEN; i++)
        pt[i] = (unsigned char)(0x41 + i);

    printf("OpenSSL runtime=%s\n", OpenSSL_version(OPENSSL_VERSION));

    ref_ok = encrypt_reference(ref_ct, ref_tag);
    printf("reference one-shot AAD: ok=%d ct=", ref_ok);
    hex(ref_ct, PT_LEN);
    printf(" tag=");
    hex(ref_tag, TAG_LEN);
    printf("\n");

    // 1. Split 32-byte AAD into two 16-byte Update calls.
    encrypt_split_aad(aad, aad + AAD_LEN / 2, &vuln);
    tag_diff = 0;
    if (vuln.second_rc && vuln.payload_rc && vuln.final_rc && vuln.tag_rc) {
        tag_diff = memcmp(vuln.tag, ref_tag, TAG_LEN) != 0;
        printf("split AAD encrypt: rc=%d second_aad_rc=%d payload_rc=%d "
               "final_rc=%d tag_rc=%d tag=",
               vuln.first_rc, vuln.second_rc, vuln.payload_rc,
               vuln.final_rc, vuln.tag_rc);
        hex(vuln.tag, TAG_LEN);
        printf(" differs_from_oneshot=%d\n", tag_diff);
    } else {
        printf("split AAD encrypt: first_rc=%d second_aad_rc=%d "
               "reject_reason=%d (%s)\n",
               vuln.first_rc, vuln.second_rc, vuln.err_reason,
               vuln.err_reason == PROV_R_UPDATE_CALL_OUT_OF_ORDER
                   ? "PROV_R_UPDATE_CALL_OUT_OF_ORDER"
                   : "other");
    }

    // If split AAD was accepted, verify tampering with each AAD chunk.
    memset(&v_good, 0, sizeof(v_good));
    memset(&v_bad_a1, 0, sizeof(v_bad_a1));
    memset(&v_bad_a2, 0, sizeof(v_bad_a2));
    if (vuln.second_rc && vuln.final_rc && vuln.tag_rc) {
        memcpy(bad_a1, aad, AAD_LEN / 2);
        memcpy(bad_a2, aad + AAD_LEN / 2, AAD_LEN / 2);
        bad_a1[0] ^= 0xFF;  // tamper in the FIRST AAD chunk
        bad_a2[0] ^= 0xFF;  // tamper in the LAST AAD chunk

        decrypt_split_aad(vuln.ct, vuln.tag, aad, aad + AAD_LEN / 2, &v_good);
        decrypt_split_aad(vuln.ct, vuln.tag, bad_a1, aad + AAD_LEN / 2, &v_bad_a1);
        decrypt_split_aad(vuln.ct, vuln.tag, aad, bad_a2, &v_bad_a2);
        printf("decrypt split AAD: unmodified_ok=%d tampered_first_chunk_ok=%d "
               "tampered_second_chunk_ok=%d\n",
               v_good.plaintext_matches, v_bad_a1.plaintext_matches,
               v_bad_a2.plaintext_matches);
    }

    // 2. Second message-length Update after AAD.
    encrypt_second_length(&len2);
    len2_diff = 0;
    if (len2.second_rc && len2.payload_rc && len2.final_rc && len2.tag_rc) {
        len2_diff = memcmp(len2.tag, ref_tag, TAG_LEN) != 0;
        printf("second length: accepted=1 tag=");
        hex(len2.tag, TAG_LEN);
        printf(" differs_from_oneshot=%d\n", len2_diff);
    } else {
        printf("second length: accepted=0 reject_reason=%d (%s)\n",
               len2.err_reason,
               len2.err_reason == PROV_R_UPDATE_CALL_OUT_OF_ORDER
                   ? "PROV_R_UPDATE_CALL_OUT_OF_ORDER"
                   : "other");
    }

    // 3. AAD after payload.
    encrypt_late_aad(&late);
    late_diff = 0;
    if (late.second_rc && late.payload_rc && late.final_rc && late.tag_rc) {
        late_diff = memcmp(late.tag, ref_tag, TAG_LEN) != 0;
        printf("late AAD after payload: accepted=1 tag=");
        hex(late.tag, TAG_LEN);
        printf(" differs_from_oneshot=%d\n", late_diff);
    } else {
        printf("late AAD after payload: accepted=0 reject_reason=%d (%s)\n",
               late.err_reason,
               late.err_reason == PROV_R_UPDATE_CALL_OUT_OF_ORDER
                   ? "PROV_R_UPDATE_CALL_OUT_OF_ORDER"
                   : "other");
    }

    printf("RESULT ref_ok=%d split_accepted=%d split_tag_differs=%d "
           "tamper_first_aad_accepted=%d tamper_second_aad_accepted=%d "
           "split_reject_reason=%d len2_accepted=%d len2_tag_differs=%d "
           "len2_reject_reason=%d late_aad_accepted=%d late_aad_tag_differs=%d "
           "late_aad_reject_reason=%d\n",
           ref_ok,
           vuln.second_rc && vuln.tag_rc, tag_diff,
           v_bad_a1.plaintext_matches, v_bad_a2.plaintext_matches,
           vuln.err_reason,
           len2.second_rc && len2.tag_rc, len2_diff, len2.err_reason,
           late.second_rc && late.tag_rc, late_diff, late.err_reason);
    return 0;
}
