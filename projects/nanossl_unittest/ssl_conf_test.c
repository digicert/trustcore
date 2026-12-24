#include "moptions.h"
#include "mtypes.h"
#include "merrors.h"
#include "ossl_types.h"
#include "ssl.h"
#include "openssl_shim.h"

#include <stdio.h>
#include <string.h>

MOC_EXTERN const SSL_METHOD *TLS_method(void);
MOC_EXTERN STACK_OF(SSL_CIPHER) *SSL_CTX_get_ciphers(const SSL_CTX *ctx);
MOC_EXTERN STACK_OF(SSL_CIPHER) *SSL_get_ciphers(const SSL *ssl);

static ubyte2 selected_cipher_id;

static sbyte4 get_test_cipher_info(sbyte4 instance, ubyte2 *cipher_id,
                                   ubyte4 *peer_curves)
{
    (void)instance;
    *cipher_id = selected_cipher_id;
    *peer_curves = 0;
    return 0;
}

static int test_current_cipher(SSL *ssl, ubyte2 id, const char *name)
{
    const SSL_CIPHER *cipher;
    SSL_SESSION session;
    NSSLgetCipherInfo saved_get_cipher_info = gNsslMethods.getCipherInfo;
    int saved_methods_valid = gNsslMethodsValid;
    int result;
#if defined(__ENABLE_DIGICERT_OPENSSL_LIB_3_5__)
    SSL_CONNECTION *connection = (SSL_CONNECTION *)ssl;
#else
    SSL *connection = ssl;
#endif
    SSL_SESSION *saved_session = connection->session;

    memset(&session, 0, sizeof(session));
    connection->session = &session;
    selected_cipher_id = id;
    gNsslMethods.getCipherInfo = get_test_cipher_info;
    gNsslMethodsValid = 1;
    cipher = SSL_get_current_cipher(ssl);
    result = cipher != NULL && strcmp(SSL_CIPHER_get_name(cipher), name) == 0;
    gNsslMethods.getCipherInfo = saved_get_cipher_info;
    gNsslMethodsValid = saved_methods_valid;
    connection->session = saved_session;
    return result;
}

static int has_cipher_name(STACK_OF(SSL_CIPHER) *ciphers, const char *name)
{
    int i;

    if (ciphers == NULL)
        return 0;

    for (i = 0; i < sk_SSL_CIPHER_num(ciphers); i++)
    {
        if (strcmp(SSL_CIPHER_get_name(sk_SSL_CIPHER_value(ciphers, i)), name) == 0)
            return 1;
    }

    return 0;
}

static int test_cipher_list_capacity(SSL *ssl)
{
    const char suite[] = "TLS_AES_128_GCM_SHA256";
    char suites[(MAX_NUM_CIPHER_IDS + 1) * sizeof(suite)];
    STACK_OF(SSL_CIPHER) *ciphers, *by_id, *tls13;
    ubyte2 ids[MAX_NUM_CIPHER_IDS];
    int i, legacy_count, count;
#if defined(__ENABLE_DIGICERT_OPENSSL_LIB_3_5__)
    SSL_CONNECTION *connection = (SSL_CONNECTION *)ssl;
#else
    SSL *connection = ssl;
#endif

    legacy_count = sk_SSL_CIPHER_num(SSL_get_ciphers(ssl)) - 1;
    if (legacy_count < 0 || legacy_count >= MAX_NUM_CIPHER_IDS)
        return 0;

    suites[0] = '\0';
    count = MAX_NUM_CIPHER_IDS - legacy_count;
    for (i = 0; i < count; i++)
    {
        if (i != 0)
            strcat(suites, ":");
        strcat(suites, suite);
    }
    if (!SSL_set_ciphersuites(ssl, suites) ||
        connection->numCipherIds != MAX_NUM_CIPHER_IDS)
        return 0;

    ciphers = connection->cipher_list;
    by_id = connection->cipher_list_by_id;
    tls13 = connection->tls13_ciphersuites;
    memcpy(ids, connection->cipherIds, sizeof(ids));

    for (; i <= MAX_NUM_CIPHER_IDS; i++)
    {
        strcat(suites, ":");
        strcat(suites, suite);
        if (SSL_set_ciphersuites(ssl, suites) ||
            connection->cipher_list != ciphers ||
            connection->cipher_list_by_id != by_id ||
            connection->tls13_ciphersuites != tls13 ||
            connection->numCipherIds != MAX_NUM_CIPHER_IDS ||
            memcmp(ids, connection->cipherIds, sizeof(ids)) != 0)
            return 0;
    }
    return 1;
}

int main(void)
{
    const SSL_METHOD *method;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONF_CTX *cctx = NULL;
    int result = 1;

    method = TLS_method();
    ctx = SSL_CTX_new(method);
    cctx = SSL_CONF_CTX_new();
    if (ctx == NULL || cctx == NULL)
        goto exit;

    SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_FILE);
    SSL_CONF_CTX_set_ssl_ctx(cctx, ctx);

    if (SSL_CONF_cmd(cctx, "Ciphersuites", "TLS_AES_128_GCM_SHA256") != 2)
        goto exit;
    if (SSL_CONF_cmd_value_type(cctx, "Ciphersuites") != SSL_CONF_TYPE_STRING
        || !has_cipher_name(SSL_CTX_get_ciphers(ctx), "TLS_AES_128_GCM_SHA256")
        || has_cipher_name(SSL_CTX_get_ciphers(ctx), "TLS_AES_256_GCM_SHA384"))
        goto exit;

#if defined(__ENABLE_DIGICERT_OPENSSL_LIB_3_0__) || defined(__ENABLE_DIGICERT_OPENSSL_LIB_3_5__)
    if (SSL_CONF_cmd(cctx, "Ciphersuites",
                     "TLS_SHA384_SHA384:TLS_AES_256_GCM_SHA384:NOT_A_CIPHER") != 2)
        goto exit;
    if (!has_cipher_name(SSL_CTX_get_ciphers(ctx), "TLS_AES_256_GCM_SHA384")
        || has_cipher_name(SSL_CTX_get_ciphers(ctx), "TLS_AES_128_GCM_SHA256"))
        goto exit;
    if (SSL_CONF_cmd(cctx, "Ciphersuites", "TLS_SHA384_SHA384:NOT_A_CIPHER") != 0
        || !has_cipher_name(SSL_CTX_get_ciphers(ctx), "TLS_AES_256_GCM_SHA384"))
        goto exit;
    if (SSL_CONF_cmd(cctx, "Ciphersuites", "TLS_AES_128_GCM_SHA256") != 2)
        goto exit;
#else
    if (SSL_CONF_cmd(cctx, "Ciphersuites",
                     "TLS_SHA384_SHA384:TLS_AES_256_GCM_SHA384") != 0
        || !has_cipher_name(SSL_CTX_get_ciphers(ctx), "TLS_AES_128_GCM_SHA256")
        || has_cipher_name(SSL_CTX_get_ciphers(ctx), "TLS_AES_256_GCM_SHA384"))
        goto exit;
#endif

    if (SSL_CONF_cmd(cctx, "Ciphersuites", "NOT_A_CIPHER") != 0)
        goto exit;
    if (SSL_CONF_cmd(cctx, "CipherString", "ECDHE-RSA-AES128-GCM-SHA256") != 2)
        goto exit;
    if (!has_cipher_name(SSL_CTX_get_ciphers(ctx), "TLS_AES_128_GCM_SHA256")
        || !has_cipher_name(SSL_CTX_get_ciphers(ctx), "ECDHE-RSA-AES128-GCM-SHA256"))
        goto exit;

    ssl = SSL_new(ctx);
    if (ssl == NULL)
        goto exit;
    if (!test_current_cipher(ssl, 0x1301, "TLS_AES_128_GCM_SHA256"))
        goto exit;

    SSL_CONF_CTX_set_ssl(cctx, ssl);
    if (SSL_CONF_cmd(cctx, "Ciphersuites", "TLS_AES_256_GCM_SHA384") != 2)
        goto exit;
    if (!has_cipher_name(SSL_get_ciphers(ssl), "TLS_AES_256_GCM_SHA384")
        || has_cipher_name(SSL_get_ciphers(ssl), "TLS_AES_128_GCM_SHA256"))
        goto exit;
    if (!test_current_cipher(ssl, 0x1302, "TLS_AES_256_GCM_SHA384"))
        goto exit;
    if (SSL_CONF_cmd(cctx, "Ciphersuites", "NOT_A_CIPHER") != 0)
        goto exit;
    if (!has_cipher_name(SSL_get_ciphers(ssl), "TLS_AES_256_GCM_SHA384")
        || has_cipher_name(SSL_get_ciphers(ssl), "TLS_AES_128_GCM_SHA256"))
        goto exit;
#if defined(__ENABLE_DIGICERT_OPENSSL_LIB_3_0__) || defined(__ENABLE_DIGICERT_OPENSSL_LIB_3_5__)
    if (SSL_CONF_cmd(cctx, "Ciphersuites",
                     "TLS_SHA384_SHA384:TLS_AES_128_GCM_SHA256") != 2
        || !has_cipher_name(SSL_get_ciphers(ssl), "TLS_AES_128_GCM_SHA256")
        || has_cipher_name(SSL_get_ciphers(ssl), "TLS_AES_256_GCM_SHA384"))
        goto exit;
    if (SSL_CONF_cmd(cctx, "Ciphersuites", "TLS_SHA384_SHA384:NOT_A_CIPHER") != 0
        || !has_cipher_name(SSL_get_ciphers(ssl), "TLS_AES_128_GCM_SHA256"))
        goto exit;
#else
    if (SSL_CONF_cmd(cctx, "Ciphersuites",
                     "TLS_SHA384_SHA384:TLS_AES_128_GCM_SHA256") != 0
        || !has_cipher_name(SSL_get_ciphers(ssl), "TLS_AES_256_GCM_SHA384")
        || has_cipher_name(SSL_get_ciphers(ssl), "TLS_AES_128_GCM_SHA256"))
        goto exit;
#endif
    if (!test_cipher_list_capacity(ssl))
        goto exit;
    if (SSL_CONF_CTX_finish(cctx) != 1)
        goto exit;

    result = 0;

exit:
    if (result != 0)
        fprintf(stderr, "OpenSSL SSL_CONF cipher configuration test failed\n");
    SSL_free(ssl);
    SSL_CONF_CTX_free(cctx);
    SSL_CTX_free(ctx);
    return result;
}
