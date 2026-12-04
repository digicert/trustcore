/* MC-173: object-local OpenSSL bounds/options, no native-global mutation. */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <stdio.h>
/* Read-only diagnostics from the matching native stack. */
extern unsigned int SSL_getMinProtoVersion(void);
extern unsigned int SSL_getMaxProtoVersion(void);
#define CHECK(e) do { if (!(e)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#e); goto fail; } } while (0)
int main(void)
{
    SSL_CTX *a = SSL_CTX_new(TLS_server_method()), *b = SSL_CTX_new(TLS_server_method());
    SSL *s = NULL, *t = NULL;
    SSL_CONF_CTX *config = NULL;
    unsigned int native_min, native_max;
    CHECK(a && b);
    native_min = SSL_getMinProtoVersion(); native_max = SSL_getMaxProtoVersion();
    CHECK(SSL_CTX_get_min_proto_version(a) == 0 && SSL_CTX_get_max_proto_version(a) == 0);
    CHECK(SSL_CTX_set_options(a, SSL_OP_NO_TLSv1_2) & SSL_OP_NO_TLSv1_2);
    CHECK(SSL_CTX_set_min_proto_version(a, 0) == 1);
    CHECK(SSL_CTX_set_max_proto_version(a, TLS1_3_VERSION) == 1);
    CHECK(SSL_CTX_get_options(a) & SSL_OP_NO_TLSv1_2);
    CHECK(SSL_CTX_get_max_proto_version(b) == 0);
    CHECK(SSL_CTX_set_max_proto_version(b, TLS1_2_VERSION) == 1);
    CHECK(SSL_CTX_get_max_proto_version(a) == TLS1_3_VERSION);
    s = SSL_new(a); t = SSL_new(b); CHECK(s && t);
    CHECK(SSL_get_min_proto_version(s) == 0 && SSL_get_max_proto_version(s) == TLS1_3_VERSION);
    CHECK(SSL_get_max_proto_version(t) == TLS1_2_VERSION);
    CHECK(SSL_CTX_set_max_proto_version(a, TLS1_2_VERSION) == 1);
    CHECK(SSL_get_max_proto_version(s) == TLS1_3_VERSION); /* SSL_new snapshots CTX */
    SSL_clear_options(s, SSL_OP_NO_TICKET);
    CHECK(SSL_get_options(s) & SSL_OP_NO_TLSv1_2);
    CHECK(SSL_set_min_proto_version(t, TLS1_3_VERSION) == 1);
    CHECK(SSL_set_max_proto_version(t, 0) == 1);
    CHECK(SSL_get_min_proto_version(t) == TLS1_3_VERSION && SSL_get_max_proto_version(t) == 0);
    CHECK(SSL_CTX_get_min_proto_version(b) == 0 && SSL_CTX_get_max_proto_version(b) == TLS1_2_VERSION);
    CHECK(SSL_CTX_set_min_proto_version(b, 0xdead) == 0);
    CHECK(SSL_CTX_get_min_proto_version(b) == 0);
    CHECK(SSL_set_max_proto_version(t, 0xdead) == 0 && SSL_get_max_proto_version(t) == 0);
    CHECK(SSL_CTX_set_min_proto_version(a, 0) == 1 && SSL_CTX_set_max_proto_version(a, 0) == 1);
    SSL_CTX_clear_options(a, SSL_OP_NO_TLSv1_2);
    CHECK(SSL_get_options(s) & SSL_OP_NO_TLSv1_2); /* no retroactive option mutation */
    config = SSL_CONF_CTX_new(); CHECK(config);
    SSL_CONF_CTX_set_flags(config, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER);
    SSL_CONF_CTX_set_ssl_ctx(config, b);
    CHECK(SSL_CONF_cmd(config, "MinProtocol", "TLSv1.3") == 2);
    CHECK(SSL_CTX_get_min_proto_version(b) == TLS1_3_VERSION);
    CHECK(SSL_CONF_cmd(config, "MaxProtocol", "None") == 2);
    CHECK(SSL_CTX_get_max_proto_version(b) == 0);
    SSL_CONF_CTX_set_ssl(config, t);
    CHECK(SSL_CONF_cmd(config, "MinProtocol", "TLSv1.2") == 2);
    CHECK(SSL_get_min_proto_version(t) == TLS1_2_VERSION);
    CHECK(SSL_CTX_get_min_proto_version(b) == TLS1_3_VERSION);
    CHECK(SSL_CONF_cmd(config, "MinProtocol", "TLSbogus") == 0);
    CHECK(SSL_get_min_proto_version(t) == TLS1_2_VERSION);
    CHECK(SSL_getMinProtoVersion() == native_min && SSL_getMaxProtoVersion() == native_max);
    SSL_CONF_CTX_free(config);
    SSL_free(s); SSL_free(t); SSL_CTX_free(a); SSL_CTX_free(b);
    puts("PASS protocol bounds/options are CTX/SSL-local; native globals unchanged"); return 0;
fail:
    ERR_print_errors_fp(stderr); SSL_CONF_CTX_free(config); SSL_free(s); SSL_free(t); SSL_CTX_free(a); SSL_CTX_free(b); return 1;
}
