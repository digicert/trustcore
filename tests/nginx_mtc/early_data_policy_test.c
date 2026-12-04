/* Early-data setters keep their pre-MC-128 behavior: CTX values are stored
 * per object, and the SSL receive limit is NanoSSL's process-wide setting. */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <stdio.h>

#define CEILING 16384
#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #expr); goto fail; } } while (0)
int main(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *other = SSL_CTX_new(TLS_server_method());
    SSL *ssl = NULL, *peer = NULL;
    CHECK(ctx != NULL && other != NULL);
    CHECK(SSL_CTX_get_recv_max_early_data(ctx) == CEILING);
    CHECK(SSL_CTX_set_recv_max_early_data(ctx, 1024) == 1);
    CHECK(SSL_CTX_get_recv_max_early_data(ctx) == 1024);
    CHECK(SSL_CTX_get_recv_max_early_data(other) == CEILING);
    CHECK(SSL_CTX_set_recv_max_early_data(ctx, CEILING) == 1);
    CHECK(SSL_CTX_get_max_early_data(ctx) == 0);
    CHECK(SSL_CTX_set_max_early_data(ctx, CEILING + 1) == 1);
    CHECK(SSL_CTX_get_max_early_data(ctx) == CEILING + 1);
    CHECK(SSL_CTX_set_max_early_data(ctx, 2048) == 1);
    CHECK(SSL_CTX_get_max_early_data(ctx) == 2048);
    CHECK(SSL_CTX_set_max_early_data(ctx, 0) == 1);
    ssl = SSL_new(ctx);
    peer = SSL_new(other);
    CHECK(ssl != NULL && peer != NULL);
    /* Before the handshake there is no native connection; the value is stored. */
    CHECK(SSL_set_max_early_data(ssl, CEILING + 1) == 1);
    CHECK(SSL_set_max_early_data(ssl, 2048) == 1);
    CHECK(SSL_set_max_early_data(ssl, 0) == 1);
#if EXPECT_0RTT
    /* The getter reads the native process-wide limit (getter fix in ssl.c). */
    CHECK(SSL_get_recv_max_early_data(ssl) == CEILING);
    CHECK(SSL_set_recv_max_early_data(ssl, 1024) == 1);
    CHECK(SSL_get_recv_max_early_data(ssl) == 1024);
    CHECK(SSL_get_recv_max_early_data(peer) == 1024);
    CHECK(SSL_set_recv_max_early_data(ssl, CEILING) == 1);
    CHECK(SSL_get_recv_max_early_data(peer) == CEILING);
#else
    /* Without native 0-RTT the process-wide limit is unavailable. */
    CHECK(SSL_get_recv_max_early_data(ssl) == 0);
    CHECK(SSL_set_recv_max_early_data(ssl, CEILING) == 0);
#endif
    SSL_free(ssl); SSL_free(peer); SSL_CTX_free(ctx); SSL_CTX_free(other);
    puts("PASS early-data setters keep pre-MC-128 behavior");
    return 0;
fail:
    SSL_free(ssl); SSL_free(peer); SSL_CTX_free(ctx); SSL_CTX_free(other);
    ERR_print_errors_fp(stderr);
    return 1;
}
