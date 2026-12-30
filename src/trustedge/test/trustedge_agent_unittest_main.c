/*
 * trustedge_agent_unittest_main.c
 *
 * Copyright 2026 DigiCert, Inc. All Rights Reserved.
 *
 * DigiCert® TrustCore SDK and TrustEdge are licensed under a dual-license model:
 *
 * 1. **Open Source License**: GNU Affero General Public License v3.0 (AGPL v3).
 * See: https://github.com/digicert/trustcore/blob/main/LICENSE.md
 * 2. **Commercial License**: Available under DigiCert's Master Services Agreement.
 * See: https://www.digicert.com/master-services-agreement/
 *
 * *Use of TrustCore SDK or TrustEdge outside the scope of AGPL v3 requires a commercial license.*
 * *Contact DigiCert at sales@digicert.com for more details.*
 *
 */

#include <unistd.h>
#include <stdlib.h>
#include "../utils/trustedge_utils.h"
#include "../agent/trustedge_agent_persist.h"
#include "../agent/trustedge_agent_unittest.h"
#include "../agent/trustedge_agent_policy_unittest.h"

#include "../../common/mdefs.h"
#include "../../common/mocana.h"

#include "../../../unit_tests/unittest.h"

#ifdef __ENABLE_DIGICERT_ID_CALLBACK__
static int testSerializeId(
    ubyte *pId, ubyte4 idLen, ubyte *pKey, ubyte4 keyLen,
    ubyte *pOutId, ubyte4 *pOutIdLen)
{
    (void) pId;
    (void) idLen;
    (void) pKey;
    (void) keyLen;
    (void) pOutId;
    (void) pOutIdLen;
    return ERR_NOT_IMPLEMENTED;
}

static int testDeserializeId(
    ubyte *pId, ubyte4 idLen, ubyte *pKey, ubyte4 *pKeyLen)
{
    (void) pId;
    (void) idLen;
    (void) pKey;
    (void) pKeyLen;
    return ERR_NOT_IMPLEMENTED;
}

static int trustedge_utils_unittest_id_callbacks(void)
{
    int retVal = 0;
    MSTATUS status;
    IdSerializationCallback oldSerialize = CRYPTO_getIdSerializationCallback();
    IdDeserializationCallback oldDeserialize = CRYPTO_getIdDeserializationCallback();
    IdSerializationCallback serialize;
    IdDeserializationCallback deserialize;
    AsymmetricKey key = {0};
    AsymmetricKey recovered = {0};
    TrustEdgeConfig config = {0};
    ubyte *pKeyData = NULL;
    ubyte4 keyLen = 0, outLen = 0;
    ubyte *pPem = NULL;
    ubyte4 pemLen = 0;
    ubyte input[] = {1, 2, 3}, output[sizeof(input)] = {0};
    ubyte outId[256] = {0};
    ubyte invalidId[] = {'a', 0, 'b'};
    sbyte *pId = NULL, *pPemPath = NULL, *pMissingId = NULL;
    char directory[] = "/tmp/trustedge-id-XXXXXX";
    char *pDirectory = NULL;
    sbyte4 cmp = 0;

    CRYPTO_setIdSerializationCallback(NULL);
    CRYPTO_setIdDeserializationCallback(NULL);
    TRUSTEDGE_utilsInitIdCallbacks();
    serialize = CRYPTO_getIdSerializationCallback();
    deserialize = CRYPTO_getIdDeserializationCallback();
    retVal += UNITTEST_TRUE(0, NULL != serialize && NULL != deserialize);
    UNITTEST_GOTO(NULL == serialize || NULL == deserialize, retVal, exit)

    pDirectory = mkdtemp(directory);
    UNITTEST_GOTO(NULL == pDirectory, retVal, exit)
    config.pKeystoreKeysDir = (sbyte *) pDirectory;
    status = COMMON_UTILS_addPathComponent(config.pKeystoreKeysDir, "test.der", &pId);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    status = COMMON_UTILS_addPathComponent(config.pKeystoreKeysDir, "test.pem", &pPemPath);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    status = COMMON_UTILS_addPathComponent(config.pKeystoreKeysDir, "missing/test.der", &pMissingId);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)

    retVal += UNITTEST_INT(0, serialize(NULL, 0, input, sizeof(input), NULL, &outLen), ERR_NULL_POINTER);
    retVal += UNITTEST_INT(0, serialize(invalidId, sizeof(invalidId), input, sizeof(input), NULL, &outLen), ERR_INVALID_INPUT);
    retVal += UNITTEST_INT(0, deserialize((ubyte *) "../test.der", 11, NULL, &outLen), ERR_FILE_INSECURE_PATH);
    outLen = sizeof(outId);
    outId[0] = 0xab;
    retVal += UNITTEST_TRUE(0, OK != serialize((ubyte *) pMissingId, DIGI_STRLEN(pMissingId),
        input, sizeof(input), outId, &outLen));
    retVal += UNITTEST_INT(0, outId[0], 0xab);

    status = serialize((ubyte *) pId, DIGI_STRLEN(pId), input, sizeof(input), NULL, &outLen);
    retVal += UNITTEST_INT(0, status, ERR_BUFFER_TOO_SMALL);
    retVal += UNITTEST_INT(0, outLen, DIGI_STRLEN(pId));
    retVal += UNITTEST_TRUE(0, FALSE == FMGMT_pathExists(pId, NULL));
    outLen = 1;
    status = serialize((ubyte *) pId, DIGI_STRLEN(pId), input, sizeof(input), outId, &outLen);
    retVal += UNITTEST_INT(0, status, ERR_BUFFER_TOO_SMALL);
    retVal += UNITTEST_TRUE(0, FALSE == FMGMT_pathExists(pId, NULL));
    outLen = sizeof(outId);
    status = serialize((ubyte *) pId, DIGI_STRLEN(pId), input, sizeof(input), outId, &outLen);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    retVal += UNITTEST_INT(0, outLen, DIGI_STRLEN(pId));
    status = DIGI_MEMCMP(pId, outId, outLen, &cmp);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    retVal += UNITTEST_INT(0, cmp, 0);

    outLen = 0;
    status = deserialize((ubyte *) pId, DIGI_STRLEN(pId), NULL, &outLen);
    retVal += UNITTEST_INT(0, status, ERR_BUFFER_TOO_SMALL);
    retVal += UNITTEST_INT(0, outLen, sizeof(input));
    outLen = 1;
    status = deserialize((ubyte *) pId, DIGI_STRLEN(pId), output, &outLen);
    retVal += UNITTEST_INT(0, status, ERR_BUFFER_TOO_SMALL);
    retVal += UNITTEST_INT(0, outLen, sizeof(input));
    outLen = sizeof(output);
    status = deserialize((ubyte *) pId, DIGI_STRLEN(pId), output, &outLen);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    status = DIGI_MEMCMP(input, output, sizeof(input), &cmp);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    retVal += UNITTEST_INT(0, cmp, 0);

    status = DIGICERT_readFile("./src/crypto/test/testRsaJsonKey.pem", &pKeyData, &keyLen);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    status = CRYPTO_initAsymmetricKey(&key);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    status = CRYPTO_initAsymmetricKey(&recovered);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    status = CRYPTO_deserializeAsymKey(pKeyData, keyLen, NULL, &key);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    status = TRUSTEDGE_utilsWriteKeyAndCert(&config, "test", &key, NULL, 0
#ifdef __ENABLE_DIGICERT_TAP__
        , NULL
#endif
        );
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    status = DIGICERT_readFile((const char *) pPemPath, &pPem, &pemLen);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    status = CRYPTO_deserializeAsymKey(pPem, pemLen, NULL, &recovered);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    retVal += UNITTEST_STATUS(0, CRYPTO_matchPublicKey(&key, &recovered));
    status = FMGMT_remove(pId, FALSE);
    UNITTEST_STATUS_GOTO(0, status, retVal, exit)
    retVal += UNITTEST_TRUE(0, OK != deserialize((ubyte *) pId, DIGI_STRLEN(pId), NULL, &outLen));

exit:
    CRYPTO_setIdSerializationCallback(testSerializeId);
    CRYPTO_setIdDeserializationCallback(NULL);
    TRUSTEDGE_utilsInitIdCallbacks();
    retVal += UNITTEST_TRUE(0, CRYPTO_getIdSerializationCallback() == testSerializeId);
    retVal += UNITTEST_TRUE(0, CRYPTO_getIdDeserializationCallback() == deserialize);
    CRYPTO_setIdSerializationCallback(NULL);
    CRYPTO_setIdDeserializationCallback(testDeserializeId);
    TRUSTEDGE_utilsInitIdCallbacks();
    retVal += UNITTEST_TRUE(0, CRYPTO_getIdSerializationCallback() == serialize);
    retVal += UNITTEST_TRUE(0, CRYPTO_getIdDeserializationCallback() == testDeserializeId);
    CRYPTO_setIdSerializationCallback(oldSerialize);
    CRYPTO_setIdDeserializationCallback(oldDeserialize);
    CRYPTO_uninitAsymmetricKey(&key, NULL);
    CRYPTO_uninitAsymmetricKey(&recovered, NULL);
    if (NULL != pId && TRUE == FMGMT_pathExists(pId, NULL))
        retVal += UNITTEST_STATUS(0, FMGMT_remove(pId, FALSE));
    if (NULL != pPemPath && TRUE == FMGMT_pathExists(pPemPath, NULL))
        retVal += UNITTEST_STATUS(0, FMGMT_remove(pPemPath, FALSE));
    if (NULL != pDirectory)
        retVal += UNITTEST_STATUS(0, FMGMT_remove((sbyte *) pDirectory, FALSE));
    DIGI_FREE((void **) &pId);
    DIGI_FREE((void **) &pPemPath);
    DIGI_FREE((void **) &pMissingId);
    if (NULL != pKeyData)
        DIGI_MEMSET_FREE(&pKeyData, keyLen);
    if (NULL != pPem)
        DIGI_MEMSET_FREE(&pPem, pemLen);
    return retVal;
}
#endif

int trustedge_agent_unittest_parse_config()
{
    int retVal = 0;
    TrustEdgeAgentContext *pCtx = NULL;
    TrustEdgeConfig *pConfig = NULL;
    sbyte *pStr;
    sbyte4 strLen;

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_2048.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';
    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_2048.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextRelease(&pCtx));

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_3072.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';
    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_3072.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextRelease(&pCtx));

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_4096.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';
    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_4096.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextRelease(&pCtx));

#if 0
    /* RSA PSS unittests do not pass */
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_pss_2048.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_pss_2048.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextRelease(&pCtx));

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_pss_3072.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_pss_3072.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextRelease(&pCtx));

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_pss_4096.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';
    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_pss_4096.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextRelease(&pCtx));
#endif

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_ec_256.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';
    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_ec_256.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextRelease(&pCtx));

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_ec_384.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';
    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_ec_384.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextRelease(&pCtx));

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_ec_521.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';
    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_ec_521.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextRelease(&pCtx));

    return retVal;
}

typedef struct
{
    char *pConfigEnv;
    sbyte *pTransport;
    ubyte4 transportPort;
    ubyte4 wsMaxBuffer;
    intBoolean chunkSupported;
    ubyte4 chunkSize;
    intBoolean enableTransportFallback;
    MSTATUS expectedStatus;
} TrustEdgeTransportConfigTest;

static int trustedge_agent_unittest_transport_config(
    TrustEdgeTransportConfigTest *pTest)
{
    int retVal = 0;
    MSTATUS status;
    TrustEdgeConfig *pConfig = NULL;
    static char defaultConfigEnv[] = "TRUSTEDGE_CONFIG=./projects/trustedge/sample/trustedge_configuration/trustedge.json";

    if (0 != putenv(pTest->pConfigEnv))
    {
        return 1;
    }

    status = TRUSTEDGE_utilsReadConfig(&pConfig);
    retVal += UNITTEST_INT(__MOC_LINE__, status, pTest->expectedStatus);
    if (OK == status)
    {
        retVal += UNITTEST_INT(
            __MOC_LINE__, NULL != pConfig->pTransport,
            NULL != pTest->pTransport);
        if (NULL != pConfig->pTransport && NULL != pTest->pTransport)
        {
            retVal += UNITTEST_INT(
                __MOC_LINE__, DIGI_STRCMP(pConfig->pTransport, pTest->pTransport), 0);
        }
        retVal += UNITTEST_INT(__MOC_LINE__, pConfig->transportPort, pTest->transportPort);
        retVal += UNITTEST_INT(__MOC_LINE__, pConfig->wsMaxBuffer, pTest->wsMaxBuffer);
        retVal += UNITTEST_INT(__MOC_LINE__, pConfig->chunkSupported, pTest->chunkSupported);
        retVal += UNITTEST_INT(__MOC_LINE__, pConfig->chunkSize, pTest->chunkSize);
        retVal += UNITTEST_INT(
            __MOC_LINE__, pConfig->enableTransportFallback,
            pTest->enableTransportFallback);
    }

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsDeleteConfig(&pConfig));
    if (0 != putenv(defaultConfigEnv))
    {
        retVal++;
    }

    return retVal;
}

int trustedge_agent_unittest_websocket_config()
{
    int retVal = 0;
    ubyte4 i;
    static char websocketConfigEnv[] = "TRUSTEDGE_CONFIG=./src/trustedge/test/data/trustedge_websocket.json";
    static char websocketDefaultsConfigEnv[] = "TRUSTEDGE_CONFIG=./src/trustedge/test/data/trustedge_websocket_defaults.json";
    static char websocketWsDefaultsConfigEnv[] = "TRUSTEDGE_CONFIG=./src/trustedge/test/data/trustedge_websocket_ws_defaults.json";
    static char websocketChunkedDefaultsConfigEnv[] = "TRUSTEDGE_CONFIG=./src/trustedge/test/data/trustedge_websocket_chunked_defaults.json";
    static char nativeMqttConfigEnv[] = "TRUSTEDGE_CONFIG=./src/trustedge/test/data/trustedge_native_mqtt.json";
    static char invalidTransportConfigEnv[] = "TRUSTEDGE_CONFIG=./src/trustedge/test/data/trustedge_invalid_transport.json";
    TrustEdgeTransportConfigTest tests[] = {
        {
            websocketConfigEnv,
            (sbyte *) "wss://", 9443, 32768, TRUE, 131072, TRUE, OK
        },
        {
            websocketDefaultsConfigEnv,
            (sbyte *) "wss://", TRUSTEDGE_TRANSPORT_WSS_PORT,
            TRUSTEDGE_TRANSPORT_WS_MAX_BUFFER, FALSE, 131072, FALSE, OK
        },
        {
            websocketWsDefaultsConfigEnv,
            (sbyte *) "ws://", TRUSTEDGE_TRANSPORT_WS_PORT,
            TRUSTEDGE_TRANSPORT_WS_MAX_BUFFER, FALSE, 131072, FALSE, OK
        },
        {
            websocketChunkedDefaultsConfigEnv,
            (sbyte *) "wss://", TRUSTEDGE_TRANSPORT_WSS_PORT,
            65536, TRUE, 65536, FALSE, OK
        },
        {
            nativeMqttConfigEnv,
            NULL, 0, TRUSTEDGE_TRANSPORT_WS_MAX_BUFFER, FALSE, 131072, FALSE, OK
        },
        {
            invalidTransportConfigEnv,
            NULL, 0, 0, FALSE, 131072, FALSE, ERR_TRUSTEDGE_AGENT
        }
    };

    for (i = 0; i < COUNTOF(tests); i++)
    {
        retVal += trustedge_agent_unittest_transport_config(tests + i);
    }

    return retVal;
}

#if defined(__ENABLE_DIGICERT_WEBSOCKET_CLIENT__)
int trustedge_agent_unittest_websocket_chunk_limit()
{
    int retVal = 0;
    MSTATUS status;
    TrustEdgeConfig config = { 0 };

    config.chunkSupported = TRUE;
    config.chunkSize = 131072;
    config.wsMaxBuffer = 32768;
    status = TRUSTEDGE_agentLimitWebSocketChunkSize_unit(&config);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    retVal += UNITTEST_INT(__MOC_LINE__, config.chunkSize, 28672);

    config.chunkSize = 65536;
    config.wsMaxBuffer = 131072;
    status = TRUSTEDGE_agentLimitWebSocketChunkSize_unit(&config);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    retVal += UNITTEST_INT(__MOC_LINE__, config.chunkSize, 65536);

    config.wsMaxBuffer = WS_BUFFER_OVERHEAD;
    status = TRUSTEDGE_agentLimitWebSocketChunkSize_unit(&config);
    retVal += UNITTEST_INT(__MOC_LINE__, status, ERR_TRUSTEDGE_AGENT);

    config.wsMaxBuffer = WS_BUFFER_OVERHEAD - 1;
    status = TRUSTEDGE_agentLimitWebSocketChunkSize_unit(&config);
    retVal += UNITTEST_INT(__MOC_LINE__, status, ERR_TRUSTEDGE_AGENT);

    config.chunkSupported = FALSE;
    config.chunkSize = 131072;
    status = TRUSTEDGE_agentLimitWebSocketChunkSize_unit(&config);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    retVal += UNITTEST_INT(__MOC_LINE__, config.chunkSize, 131072);

    return retVal;
}

int trustedge_agent_unittest_websocket_fallback()
{
    int retVal = 0;
    ubyte4 i;
    struct
    {
        MSTATUS status;
        byteBoolean canFallback;
    } tests[] = {
        { ERR_TCP_CONNECT_ERROR, TRUE },
        { ERR_WS_HANDSHAKE_FAILED, TRUE },
        { ERR_WS_SUBPROTOCOL_MISMATCH, TRUE },
        { ERR_HTTP_RESPONSE, FALSE },
        { ERR_SSL_CERT_VALIDATION_FAILED, FALSE },
        { ERR_MQTT_AUTH_METHOD_MISMATCH, FALSE },
        { ERR_GENERAL, FALSE }
    };

    for (i = 0; i < COUNTOF(tests); i++)
    {
        retVal += UNITTEST_INT(
            __MOC_LINE__,
            TRUSTEDGE_agentTransportFailureCanFallback_unit(tests[i].status),
            tests[i].canFallback);
    }

    return retVal;
}
#endif

int trustedge_agent_unittest_nbirth_body()
{
    int retVal = 0;
    TrustEdgeAgentContext *pCtx = NULL;
    TrustEdgeConfig *pConfig = NULL;
    ubyte *pMsg = NULL;
    ubyte4 msgLen = 0;
    sbyte *pMsgBody = "{\"deviceId\":\"abd104bd-54c4-49a8-b9be-db7edc576787\",\"accountId\":\"ddcef16b-891e-4b08-93c2-df6cac44f407\",\"divisionId\":\"0c56d835-c1c5-4862-963f-5943e9ed5480\",\"deviceGroupId\":\"c30853d1-1961-4507-a416-fac2b63585c5\",\"deviceState\":\"Updated\"}";
    sbyte *pStr;
    sbyte4 strLen;
    sbyte4 cmpRes = -1;

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_2048.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';
    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_2048.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentCreateNBirthMsg_unit(pCtx, &pMsg, &msgLen));
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextRelease(&pCtx));

    retVal += UNITTEST_STATUS(__MOC_LINE__, DIGI_MEMCMP(pMsg + msgLen - DIGI_STRLEN(pMsgBody), pMsgBody, DIGI_STRLEN(pMsgBody), &cmpRes));
    retVal += UNITTEST_INT(__MOC_LINE__, cmpRes, 0);

    DIGI_FREE((void **) &pMsg);

    return retVal;
}

typedef struct
{
    sbyte *pFile;
    TrustEdgeAgentPolicyNode *pExpected;
} PendingPolicyTest;

static int compare_policy_nodes(TrustEdgeAgentPolicyNode *pNode, TrustEdgeAgentPolicyNode *pExpected)
{
    int retVal = 0;

    do
    {
        if (NULL == pExpected)
        {
            if (NULL != pNode)
                retVal += UNITTEST_STATUS(__MOC_LINE__, ERR_GENERAL);

            break;
        }
        else if (NULL == pNode)
        {
            retVal += UNITTEST_STATUS(__MOC_LINE__, ERR_GENERAL);
            break;
        }

        retVal += UNITTEST_INT(__MOC_LINE__, pNode->type, pExpected->type);
        retVal += UNITTEST_INT(__MOC_LINE__, DIGI_STRCMP(pNode->pId, pExpected->pId), 0);
        if (NULL != pExpected->pDeploymentId)
            retVal += UNITTEST_INT(__MOC_LINE__, DIGI_STRCMP(pNode->pDeploymentId, pExpected->pDeploymentId), 0);
        else if (NULL != pNode->pDeploymentId)
            retVal += UNITTEST_STATUS(__MOC_LINE__, ERR_GENERAL);
        retVal += UNITTEST_INT(__MOC_LINE__, DIGI_STRCMP(pNode->pDeviceGroupId, pExpected->pDeviceGroupId), 0);
        retVal += UNITTEST_INT(__MOC_LINE__, pNode->priority, pExpected->priority);

        pNode = pNode->pNext;
        pExpected = pExpected->pNext;

    } while (NULL != pExpected);

    return retVal;
}

static int test_pending_policy(int h, PendingPolicyTest *pTest)
{
    int retVal = 0;
    ubyte *pMsg = NULL;
    ubyte4 msgLen = 0;
    TrustEdgeAgentContext *pCtx = NULL;
    TrustEdgeConfig *pConfig = NULL;
    sbyte *pStr;
    sbyte4 strLen;

    retVal += UNITTEST_STATUS(h, DIGICERT_readFile(pTest->pFile, &pMsg, &msgLen));

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_2048.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';
    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_2048.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(h, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    retVal += UNITTEST_STATUS(h, TRUSTEDGE_agentParsePendingPolicies_unit(pCtx, pMsg, msgLen));
    retVal += compare_policy_nodes(((TrustEdgeAgentCtx *) pCtx)->pPendingPolicies, pTest->pExpected);
    retVal += UNITTEST_STATUS(h, TRUSTEDGE_agentContextRelease(&pCtx));

    DIGI_FREE((void **) &pMsg);

    return retVal;
}

int trustedge_agent_unittest_pending_policies()
{
    int retVal = 0;
    ubyte4 i;
    TrustEdgeAgentPolicyNode pending_policy_basic = {
        .type = TE_POLICY_TYPE_CERTIFICATE,
        .pId = "294820113",
        .pDeploymentId = NULL,
        .pDeviceGroupId = "c30853d1-1961-4507-a416-fac2b63585c5",
        .priority = 0,
        .pNext = NULL
    };

    TrustEdgeAgentPolicyNode pending_policy_basic_2 = {
        .type = TE_POLICY_TYPE_CERTIFICATE,
        .pId = "IOT_9343cc63-ca25-4f3c-a180-3c4d18bb8bcc",
        .pDeploymentId = NULL,
        .pDeviceGroupId = "c30853d1-1961-4507-a416-fac2b63585c5",
        .priority = 1,
        .pNext = NULL
    };

    TrustEdgeAgentPolicyNode pending_policy_priority_ordering_4 = {
        .type = TE_POLICY_TYPE_CERTIFICATE,
        .pId = "294820115",
        .pDeploymentId = NULL,
        .pDeviceGroupId = "c30853d1-1961-4507-a416-fac2b63585c5",
        .priority = 15,
        .pNext = NULL
    };
    TrustEdgeAgentPolicyNode pending_policy_priority_ordering_3 = {
        .type = TE_POLICY_TYPE_CERTIFICATE,
        .pId = "294820126",
        .pDeploymentId = NULL,
        .pDeviceGroupId = "c30853d1-1961-4507-a416-fac2b63585c5",
        .priority = 9,
        .pNext = &pending_policy_priority_ordering_4
    };
    TrustEdgeAgentPolicyNode pending_policy_priority_ordering_2 = {
        .type = TE_POLICY_TYPE_CERTIFICATE,
        .pId = "294820119",
        .pDeploymentId = NULL,
        .pDeviceGroupId = "c30853d1-1961-4507-a416-fac2b63585c5",
        .priority = 9,
        .pNext = &pending_policy_priority_ordering_3
    };
    TrustEdgeAgentPolicyNode pending_policy_priority_ordering_1 = {
        .type = TE_POLICY_TYPE_CERTIFICATE,
        .pId = "294820114",
        .pDeploymentId = NULL,
        .pDeviceGroupId = "c30853d1-1961-4507-a416-fac2b63585c5",
        .priority = 5,
        .pNext = &pending_policy_priority_ordering_2
    };
    TrustEdgeAgentPolicyNode pending_policy_priority_ordering = {
        .type = TE_POLICY_TYPE_CERTIFICATE,
        .pId = "294820110",
        .pDeploymentId = NULL,
        .pDeviceGroupId = "c30853d1-1961-4507-a416-fac2b63585c5",
        .priority = 0,
        .pNext = &pending_policy_priority_ordering_1
    };

    TrustEdgeAgentPolicyNode pending_policy_all_policy_types_1 = {
        .type = TE_POLICY_TYPE_CERTIFICATE,
        .pId = "294820115",
        .pDeploymentId = NULL,
        .pDeviceGroupId = "c30853d1-1961-4507-a416-fac2b63585c5",
        .priority = 1,
        .pNext = NULL
    };
    TrustEdgeAgentPolicyNode pending_policy_all_policy_types = {
        .type = TE_POLICY_TYPE_UPDATE,
        .pId = "294820116",
        .pDeploymentId = "5088534",
        .pDeviceGroupId = "c30853d1-1961-4507-a416-fac2b63585c5",
        .priority = 0,
        .pNext = &pending_policy_all_policy_types_1
    };

    PendingPolicyTest tests[] = {
        {
            "./src/trustedge/test/data/pending_policy_basic.json",
            &pending_policy_basic
        },
        {
            "./src/trustedge/test/data/pending_policy_basic_2.json",
            &pending_policy_basic_2
        },
        {
            "./src/trustedge/test/data/pending_policy_priority_ordering.json",
            &pending_policy_priority_ordering
        },
        {
            "./src/trustedge/test/data/pending_policy_all_policy_types.json",
            &pending_policy_all_policy_types
        }
    };

    for (i = 0; i < COUNTOF(tests); i++)
        retVal += test_pending_policy(i, tests + i);

    return retVal;
}

static int test_cert_template(int h, char *pKeyFile, char *pFile)
{
    int retVal = 0;
    ubyte *pMsg = NULL;
    ubyte4 msgLen = 0;
    TrustEdgeAgentContext *pCtx = NULL;
    TrustEdgeAgentCtx *pContext = NULL;
    TrustEdgeConfig *pConfig = NULL;
    TrustEdgeAgentPolicyNode node = {
        .pId = "TEST_POLICY_ID_DO_NOT_CHANGE"
    };
    ubyte *pReq = NULL;
    ubyte4 reqLen = 0;
    AsymmetricKey *pAsymKey = NULL;
    sbyte *pStr;
    sbyte strLen;
    ubyte *pKey = NULL;
    ubyte4 keyLen = 0;

    retVal += UNITTEST_STATUS(h, DIGICERT_readFile(pFile, &pMsg, &msgLen));

    retVal += UNITTEST_STATUS(h, DIGICERT_readFile(pKeyFile, &pKey, &keyLen));
    retVal += UNITTEST_STATUS(h, DIGI_CALLOC((void **) &pAsymKey, sizeof(AsymmetricKey), 1));
    retVal += UNITTEST_STATUS(h, CRYPTO_deserializeAsymKey(pKey, keyLen, NULL, pAsymKey));

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_2048.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';
    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_2048.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(h, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    pContext = pCtx;
    pContext->curPolicy.pPolicy = &node;
    pContext->curPolicy.data.cps.pNewKey = pAsymKey;
    pContext->curPolicy.pPolicy->pCertSpecJson = pMsg;
    pContext->curPolicy.pPolicy->certSpecJsonLen = msgLen;
    retVal += UNITTEST_STATUS(h, TRUSTEDGE_agentConstructCertificateRequest_unit(pCtx, &pReq, &reqLen));
    retVal += UNITTEST_STATUS(h, TRUSTEDGE_agentContextRelease(&pCtx));

    DIGI_FREE((void **) &pKey);
    DIGI_FREE((void **) &pReq);
    DIGI_FREE((void **) &pMsg);
    DIGI_FREE((void **) &pReq);
    DIGI_FREE((void **) &pKey);

    return retVal;
}

int trustedge_agent_unittest_cert_template()
{
    char *pCertTemplateFiles[] = {
        "./src/trustedge/test/data/cert_template_rsa_2048_basic.json",
        "./src/trustedge/test/data/cert_template_ec_256_basic.json",
        "./src/trustedge/test/data/cert_template_san.json",
        "./src/trustedge/test/data/cert_template_ext_attrs.json"
    };
    char *pKeyFiles[] = {
        "./projects/trustedge/sample/Keystore/keys/rsa_2048.pem",
        "./projects/trustedge/sample/Keystore/keys/ec_256.pem",
        "./projects/trustedge/sample/Keystore/keys/rsa_2048.pem",
        "./projects/trustedge/sample/Keystore/keys/rsa_2048.pem"
    };
    int retVal = 0;
    unsigned int i;

    for (i = 0; i < COUNTOF(pCertTemplateFiles); i++)
        retVal += test_cert_template(i, pKeyFiles[i], pCertTemplateFiles[i]);

    return retVal;
}

static int trustedge_utils_unittest_valid_window_test()
{
    int ret = 0;
    sbyte *pCurrentTime = NULL;
    int timeWindow = 3;

    ret = UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsGetTime(&pCurrentTime, 0));
    if (ret > 0)
        goto exit;

    sleep(1);
    if (FALSE == TRUSTEDGE_utilsInValidTimeWindow(pCurrentTime, timeWindow))
    {
        ret = 1;
    }

    sleep(3);
    if (TRUE == TRUSTEDGE_utilsInValidTimeWindow(pCurrentTime, timeWindow))
    {
        ret = 1;
    }

exit:

    DIGI_FREE((void **) &pCurrentTime);
    return ret;
}

static int trustedge_agent_unittest_persist_cert_spec(
    sbyte *pFile,
    ubyte *pReq,
    ubyte4 reqLen,
    sbyte *pKeySource,
    sbyte *pKeyAlgorithm,
    sbyte *pKeyAlias,
    sbyte *pId,
    sbyte *pCertAlias,
    sbyte *pCertFile)
{
    ubyte *pData = NULL;
    ubyte4 dataLen = 0;
    int retVal = 0;
    TrustEdgeAgentContext *pCtx = NULL;
    TrustEdgeConfig *pConfig = NULL;
    sbyte *pStr;
    sbyte4 strLen;

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_utilsReadConfig (&pConfig));
    if (retVal > 0)
        goto exit;

    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_2048.json";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapConfig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapConfig[strLen] = '\0';
    pStr = "./projects/trustedge/sample/bootstrap_configuration/config_rsa_2048.sig";
    strLen = DIGI_STRLEN(pStr);
    DIGI_MALLOC_MEMCPY ((void **)&pConfig->pBootstrapSig, strLen + 1, pStr, strLen);
    pConfig->pBootstrapSig[strLen] = '\0';
    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextAcquire(&pCtx, &pConfig));
    if (retVal > 0)
        goto exit;

    retVal += UNITTEST_STATUS(__MOC_LINE__, DIGICERT_readFile(pFile, &pData, &dataLen));
    if (retVal > 0)
        goto exit;

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentPersistCertSpec(pCtx, pData, dataLen, pKeySource, DIGI_STRLEN(pKeySource), pKeyAlgorithm, DIGI_STRLEN(pKeyAlgorithm), pKeyAlias));
    if (retVal > 0)
        goto exit;

    DIGI_FREE((void **) &pData);
    retVal += UNITTEST_STATUS(__MOC_LINE__, DIGICERT_readFile(pCertFile, &pData, &dataLen));
    if (retVal > 0)
        goto exit;

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentPersistCertSpecAddCert(pCtx, pId, pReq, reqLen, pCertAlias, pData, dataLen));
    if (retVal > 0)
        goto exit;

    retVal += UNITTEST_STATUS(__MOC_LINE__, TRUSTEDGE_agentContextRelease(&pCtx));
    if (retVal > 0)
        goto exit;

exit:

    DIGI_FREE((void **) &pData);

    return retVal;
}

static int trustedge_agent_unittest_persist_cert_spec_all()
{
    int retVal = 0;

    retVal += trustedge_agent_unittest_persist_cert_spec(
        "./projects/trustedge/sample/messages/cert_policy_flow/data/cert_spec.json",
        "test",
        4,
        "SW",
        "RSA+2048",
        "294820113",
        "294820113",
        "294820113",
        "./src/crypto/test/testRsaJsonCert.pem");

    return retVal;
}

int main()
{
    int retVal = 0;
    static char defaultConfigEnv[] = "TRUSTEDGE_CONFIG=./projects/trustedge/sample/trustedge_configuration/trustedge.json";

    DIGICERT_initDigicert();
    MSG_LOG_init(MSG_LOG_ERROR);

    putenv(defaultConfigEnv);

#ifdef __ENABLE_DIGICERT_ID_CALLBACK__
    retVal += trustedge_utils_unittest_id_callbacks();
#endif
    retVal += trustedge_utils_unittest_valid_window_test();
    retVal += trustedge_agent_unittest_parse_config();
    retVal += trustedge_agent_unittest_websocket_config();
#if defined(__ENABLE_DIGICERT_WEBSOCKET_CLIENT__)
    retVal += trustedge_agent_unittest_websocket_chunk_limit();
    retVal += trustedge_agent_unittest_websocket_fallback();
#endif
    retVal += trustedge_agent_unittest_nbirth_body();
    retVal += trustedge_agent_unittest_pending_policies();
    retVal += trustedge_agent_unittest_cert_template();
    retVal += trustedge_agent_unittest_persist_cert_spec_all();

    MSG_LOG_uninit();
    DIGICERT_freeDigicert();

    return retVal;
}
