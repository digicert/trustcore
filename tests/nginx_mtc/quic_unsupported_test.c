/* MC-128: ABI compatibility must not pretend to implement QUIC.
 * Link against the built shim and matching libcrypto, not system libssl. */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <stdio.h>

static int unsupported(const char *name, int result)
{
    unsigned long error = ERR_get_error();
    if (result != 0 || ERR_GET_LIB(error) != ERR_LIB_SSL
        || ERR_GET_REASON(error) != ERR_R_UNSUPPORTED || ERR_peek_error() != 0) {
        fprintf(stderr, "%s did not fail closed with ERR_R_UNSUPPORTED\n", name);
        return 0;
    }
    printf("PASS %s: unsupported\n", name);
    return 1;
}

int main(void)
{
    int ok = 1;
    ERR_clear_error();
    ok &= unsupported("SSL_set_quic_tls_cbs",
                      SSL_set_quic_tls_cbs(NULL, NULL, NULL));
    ok &= unsupported("SSL_set_quic_tls_transport_params",
                      SSL_set_quic_tls_transport_params(NULL, NULL, 0));
    ok &= unsupported("SSL_set_quic_tls_early_data_enabled",
                      SSL_set_quic_tls_early_data_enabled(NULL, 0));
    ok &= unsupported("SSL_CTX_compress_certs",
                      SSL_CTX_compress_certs(NULL, 0));
    return ok ? 0 : 1;
}
