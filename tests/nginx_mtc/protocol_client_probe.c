/* Hermetic TCP loopback companion: protocol selection, not PKI acceptance. */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <signal.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int fd = -1, result = 2;
    struct sockaddr_in address;
    if (argc != 4) return 2;
    signal(SIGPIPE, SIG_IGN); alarm(10);
    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) goto cleanup;
    /* Only public test credentials on loopback are used. Full MTC/PKI trust
     * continues to be covered independently by local_integration.py. */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    if (!strcmp(argv[2], "13-only")) SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_2);
    else if (!strcmp(argv[2], "12-only")) SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3);
    else if (strcmp(argv[2], "mixed") && strcmp(argv[2], "ssl13-only") && strcmp(argv[2], "ssl12-only")) goto cleanup;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) goto cleanup;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET; address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons((unsigned short)atoi(argv[1]));
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&address, sizeof(address)) < 0) goto cleanup;
    ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, fd) != 1 || SSL_set_tlsext_host_name(ssl, argv[3]) != 1) goto cleanup;
    if (!strcmp(argv[2], "ssl13-only") && SSL_set_min_proto_version(ssl, TLS1_3_VERSION) != 1) goto cleanup;
    if (!strcmp(argv[2], "ssl12-only") && SSL_set_max_proto_version(ssl, TLS1_2_VERSION) != 1) goto cleanup;
    if (SSL_connect(ssl) != 1) { result = 1; goto cleanup; }
    printf("PROTOCOL=%s\n", SSL_get_version(ssl));
    result = 0;
cleanup:
    if (result) ERR_print_errors_fp(stderr);
    SSL_free(ssl); SSL_CTX_free(ctx); if (fd >= 0) close(fd);
    return result;
}
