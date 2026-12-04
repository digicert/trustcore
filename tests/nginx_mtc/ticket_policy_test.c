/* Native connection policy checks before ClientHello: no private fixtures needed. */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

static long native_count(SSL_CTX *ctx, int zero_on_ssl, int no_ticket)
{
    int listener = -1, client = -1, server = -1;
    struct sockaddr_in addr;
    socklen_t length = sizeof(addr);
    SSL *ssl = NULL;
    long count = -1;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) < 0
        || listen(listener, 1) < 0 || getsockname(listener, (struct sockaddr *)&addr, &length) < 0)
        goto cleanup;
    client = socket(AF_INET, SOCK_STREAM, 0);
    if (client < 0 || connect(client, (struct sockaddr *)&addr, length) < 0)
        goto cleanup;
    server = accept(listener, NULL, NULL);
    if (server < 0 || fcntl(server, F_SETFL, O_NONBLOCK) < 0)
        goto cleanup;
    ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, server) != 1)
        goto cleanup;
    SSL_set_accept_state(ssl);
    if (zero_on_ssl && SSL_set_num_tickets(ssl, 0) != 1)
        goto cleanup;
    if (no_ticket > 0)
        SSL_set_options(ssl, SSL_OP_NO_TICKET);
    else if (no_ticket < 0)
        SSL_clear_options(ssl, SSL_OP_NO_TICKET);
    /* No peer ClientHello is supplied: instantiate native policy, then WANT_READ.
     * SSL_get_num_tickets reads that native connection, not only the CTX field. */
    (void)SSL_do_handshake(ssl);
    count = (long)SSL_get_num_tickets(ssl);
cleanup:
    SSL_free(ssl);
    if (server >= 0) close(server);
    if (client >= 0) close(client);
    if (listener >= 0) close(listener);
    return count;
}

int main(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    long count;
    int ok = 0;
    if (!ctx) goto cleanup;
    count = native_count(ctx, 0, 0);
    if (count != 2) { fprintf(stderr, "default native count: %ld != 2\n", count); goto cleanup; }
    count = native_count(ctx, 0, 1);
    if (count != 0) { fprintf(stderr, "SSL_OP_NO_TICKET native count: %ld != 0\n", count); goto cleanup; }
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    count = native_count(ctx, 0, 0);
    if (count != 0) { fprintf(stderr, "inherited CTX NO_TICKET count: %ld != 0\n", count); goto cleanup; }
    count = native_count(ctx, 0, -1);
    if (count != 2) { fprintf(stderr, "per-SSL explicit clear count: %ld != 2\n", count); goto cleanup; }
    SSL_CTX_clear_options(ctx, SSL_OP_NO_TICKET);
    count = native_count(ctx, 1, 0);
    if (count != 0) { fprintf(stderr, "per-SSL zero native count: %ld != 0\n", count); goto cleanup; }
    if (SSL_CTX_set_num_tickets(ctx, 0) != 1) goto cleanup;
    count = native_count(ctx, 0, 0);
    if (count != 0) { fprintf(stderr, "per-CTX zero native count: %ld != 0\n", count); goto cleanup; }
    puts("PASS server native ticket policy: default 2, option off, SSL zero, CTX zero");
    ok = 1;
cleanup:
    if (!ok) ERR_print_errors_fp(stderr);
    SSL_CTX_free(ctx);
    return ok ? 0 : 1;
}
