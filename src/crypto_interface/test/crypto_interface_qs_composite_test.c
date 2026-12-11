/*
 * crypto_interface_qs_composite_test.c
 *
 * RFC 10073 composite signature test vectors.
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
 */

#include "../../common/initmocana.h"
#include "../../common/absstream.h"
#include "../../common/base64.h"
#include "../../common/mjson.h"
#include "../../common/memfile.h"
#include "../../common/tree.h"
#include "../../asn1/parseasn1.h"
#include "../../asn1/parsecert.h"
#include "../../crypto/asn1cert.h"
#include "../../crypto/pubcrypto.h"
#include "../../crypto/sha3.h"
#include "../../crypto_interface/crypto_interface_priv.h"
#include "../../crypto_interface/cryptointerface.h"
#include "../../crypto_interface/crypto_interface_qs_composite.h"
#include "../../../unit_tests/unittest.h"
#include "../../../unit_tests/unittest_utils.h"

#include <string.h>

#if defined(__ENABLE_DIGICERT_PQC_SIG__) && defined(__ENABLE_DIGICERT_PQC_SIG_STREAMING__)

static MocCtx gpMocCtx = NULL;

#ifdef __ENABLE_DIGICERT_HW_SIMULATOR_TEST__
static void *gpHwAccelCtx = NULL;
#endif

#define RFC10073_COMPOSITE_TEST_VECTORS \
    "../../../javacsp/src/main/java/com/digicert/crypto/test/pqc/crypto/composite/testvectors.json"

static int testCompositeVector(
    JSON_ContextType *pJsonCtx,
    ubyte4 vectorNdx,
    const ubyte *pMessage,
    ubyte4 messageLen,
    const ubyte *pContext,
    ubyte4 contextLen,
    int hint)
{
    MSTATUS status = OK;
    int retVal = 0;
    sbyte *pPrivateKeyB64 = NULL;
    sbyte *pCertificateB64 = NULL;
    sbyte *pSignatureB64 = NULL;
    sbyte *pContextSignatureB64 = NULL;
    ubyte *pPrivateKeyDer = NULL;
    ubyte4 privateKeyDerLen = 0;
    ubyte *pCertificate = NULL;
    ubyte4 certificateLen = 0;
    ubyte *pVectorSignature = NULL;
    ubyte4 vectorSignatureLen = 0;
    ubyte *pContextVectorSignature = NULL;
    ubyte4 contextVectorSignatureLen = 0;
    ubyte pPreHashedMessage[SHAKE256_RESULT_SIZE];
    ubyte4 preHashedMessageLen = 0;
    ubyte *pSerializedKey1 = NULL;
    ubyte4 serializedKey1Len = 0;
    ubyte *pSerializedKey2 = NULL;
    ubyte4 serializedKey2Len = 0;
    ubyte *pSignature = NULL;
    ubyte4 signatureLen = 0;
    ubyte4 verifyStatus = 1;
    sbyte4 cmpResult = -1;
    MemFile memFile;
    CStream cs;
    ASN1_ITEMPTR pCertRoot = NULL;
    ASN1_ITEMPTR pCertSequence = NULL;
    AsymmetricKey key = {0};
    AsymmetricKey roundTripKey = {0};
    AsymmetricKey verifyKey = {0};
    int keyInitialized = FALSE;
    int roundTripKeyInitialized = FALSE;
    int verifyKeyInitialized = FALSE;

    status = JSON_getJsonStringValue(
        pJsonCtx, vectorNdx, "sk_pkcs8", &pPrivateKeyB64, TRUE);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = JSON_getJsonStringValue(
        pJsonCtx, vectorNdx, "x5c", &pCertificateB64, TRUE);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = JSON_getJsonStringValue(
        pJsonCtx, vectorNdx, "s", &pSignatureB64, TRUE);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = JSON_getJsonStringValue(
        pJsonCtx, vectorNdx, "sWithContext", &pContextSignatureB64, TRUE);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = BASE64_decodeMessage((const ubyte *) pPrivateKeyB64,
                                  (ubyte4) strlen(pPrivateKeyB64),
                                  &pPrivateKeyDer, &privateKeyDerLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = BASE64_decodeMessage((const ubyte *) pCertificateB64,
                                  (ubyte4) strlen(pCertificateB64),
                                  &pCertificate, &certificateLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = BASE64_decodeMessage((const ubyte *) pSignatureB64,
                                  (ubyte4) strlen(pSignatureB64),
                                  &pVectorSignature, &vectorSignatureLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = BASE64_decodeMessage((const ubyte *) pContextSignatureB64,
                                  (ubyte4) strlen(pContextSignatureB64),
                                  &pContextVectorSignature,
                                  &contextVectorSignatureLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_initAsymmetricKey(&key);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;
    keyInitialized = TRUE;

    status = CRYPTO_deserializeAsymKey(
        MOC_ASYM(gpHwAccelCtx) pPrivateKeyDer, privateKeyDerLen, NULL, &key);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_initAsymmetricKey(&verifyKey);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;
    verifyKeyInitialized = TRUE;

    status = MF_attach(&memFile, certificateLen, pCertificate);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;
    CS_AttachMemFile(&cs, &memFile);

    status = ASN1_Parse(cs, &pCertRoot);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    pCertSequence = ASN1_FIRST_CHILD(pCertRoot);
    if (NULL == pCertSequence)
    {
        retVal += UNITTEST_STATUS(hint, ERR_CERT_INVALID_STRUCT);
        goto exit;
    }

    status = X509_setKeyFromSubjectPublicKeyInfo(
        MOC_ASYM(gpHwAccelCtx) pCertSequence, cs, &verifyKey);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = X509_verifySignature(
        MOC_ASYM(gpHwAccelCtx) pCertSequence, cs, &verifyKey);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_compositePreHashMessage(
        MOC_ASYM(gpHwAccelCtx) &key, pMessage, messageLen,
        pPreHashedMessage, sizeof(pPreHashedMessage), &preHashedMessageLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_compositeVerify(
        MOC_ASYM(gpHwAccelCtx) &verifyKey, NULL, 0, pPreHashedMessage,
        preHashedMessageLen, pVectorSignature, vectorSignatureLen,
        &verifyStatus);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;
    if (0 != verifyStatus)
    {
        retVal += UNITTEST_STATUS(hint, ERR_INVALID_INPUT);
        goto exit;
    }

    verifyStatus = 0;
    status = CRYPTO_INTERFACE_QS_compositeVerify(
        MOC_ASYM(gpHwAccelCtx) &verifyKey, pContext, contextLen,
        pPreHashedMessage, preHashedMessageLen, pContextVectorSignature,
        contextVectorSignatureLen, &verifyStatus);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;
    if (0 != verifyStatus)
    {
        retVal += UNITTEST_STATUS(hint, ERR_INVALID_INPUT);
        goto exit;
    }

    verifyStatus = 0;
    status = CRYPTO_INTERFACE_QS_compositeVerify(
        MOC_ASYM(gpHwAccelCtx) &verifyKey, NULL, 0, pPreHashedMessage,
        preHashedMessageLen, pContextVectorSignature,
        contextVectorSignatureLen, &verifyStatus);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;
    if (0 == verifyStatus)
    {
        retVal += UNITTEST_STATUS(hint, ERR_INVALID_INPUT);
        goto exit;
    }

    status = CRYPTO_serializeAsymKey(
        MOC_ASYM(gpHwAccelCtx) &key, privateKeyInfoDer,
        &pSerializedKey1, &serializedKey1Len);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_initAsymmetricKey(&roundTripKey);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;
    roundTripKeyInitialized = TRUE;

    status = CRYPTO_deserializeAsymKey(
        MOC_ASYM(gpHwAccelCtx) pSerializedKey1, serializedKey1Len,
        NULL, &roundTripKey);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_serializeAsymKey(
        MOC_ASYM(gpHwAccelCtx) &roundTripKey, privateKeyInfoDer,
        &pSerializedKey2, &serializedKey2Len);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    if (serializedKey1Len != serializedKey2Len)
    {
        retVal += UNITTEST_STATUS(hint, ERR_CMP);
        goto exit;
    }

    status = DIGI_MEMCMP(
        pSerializedKey1, pSerializedKey2, serializedKey1Len, &cmpResult);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;
    if (0 != cmpResult)
    {
        retVal += UNITTEST_STATUS(hint, ERR_CMP);
        goto exit;
    }

    status = CRYPTO_INTERFACE_QS_compositeGetSigLen(
        MOC_ASYM(gpHwAccelCtx) &roundTripKey, &signatureLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = DIGI_MALLOC((void **) &pSignature, signatureLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_compositeSign(
        MOC_ASYM(gpHwAccelCtx) &roundTripKey, RANDOM_rngFun, g_pRandomContext,
        pContext, contextLen,
        pPreHashedMessage, preHashedMessageLen, pSignature, signatureLen,
        &signatureLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    verifyStatus = 1;
    status = CRYPTO_INTERFACE_QS_compositeVerify(
        MOC_ASYM(gpHwAccelCtx) &verifyKey, pContext, contextLen,
        pPreHashedMessage,
        preHashedMessageLen, pSignature, signatureLen, &verifyStatus);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK == status && 0 != verifyStatus)
        retVal += UNITTEST_STATUS(hint, ERR_INVALID_INPUT);

exit:
    if (NULL != pCertRoot)
        TREE_DeleteTreeItem((TreeItem *) pCertRoot);
    if (keyInitialized)
        CRYPTO_uninitAsymmetricKey(&key, NULL);
    if (roundTripKeyInitialized)
        CRYPTO_uninitAsymmetricKey(&roundTripKey, NULL);
    if (verifyKeyInitialized)
        CRYPTO_uninitAsymmetricKey(&verifyKey, NULL);
    if (NULL != pPrivateKeyB64)
        DIGI_FREE((void **) &pPrivateKeyB64);
    if (NULL != pCertificateB64)
        DIGI_FREE((void **) &pCertificateB64);
    if (NULL != pSignatureB64)
        DIGI_FREE((void **) &pSignatureB64);
    if (NULL != pContextSignatureB64)
        DIGI_FREE((void **) &pContextSignatureB64);
    if (NULL != pPrivateKeyDer)
        DIGI_FREE((void **) &pPrivateKeyDer);
    if (NULL != pCertificate)
        DIGI_FREE((void **) &pCertificate);
    if (NULL != pVectorSignature)
        DIGI_FREE((void **) &pVectorSignature);
    if (NULL != pContextVectorSignature)
        DIGI_FREE((void **) &pContextVectorSignature);
    if (NULL != pSerializedKey1)
        DIGI_FREE((void **) &pSerializedKey1);
    if (NULL != pSerializedKey2)
        DIGI_FREE((void **) &pSerializedKey2);
    if (NULL != pSignature)
        DIGI_FREE((void **) &pSignature);
    (void) DIGI_MEMSET(pPreHashedMessage, 0, sizeof(pPreHashedMessage));

    return retVal;
}

int crypto_interface_qs_composite_test_init()
{
    MSTATUS status = OK;
    int retVal = 0;
    ubyte *pVectors = NULL;
    ubyte4 vectorsLen = 0;
    ubyte *pMessage = NULL;
    ubyte4 messageLen = 0;
    sbyte *pMessageB64 = NULL;
    sbyte *pContextB64 = NULL;
    ubyte *pContext = NULL;
    ubyte4 contextLen = 0;
    JSON_ContextType *pJsonCtx = NULL;
    JSON_TokenType testsToken = {0};
    JSON_TokenType testToken = {0};
    ubyte4 testsNdx = 0;
    ubyte4 numTests = 0;
    ubyte4 vectorNdx = 0;
    ubyte4 lastNdx = 0;
    ubyte4 vectorCount = 0;
    ubyte4 numTokens = 0;
    ubyte4 i = 0;
    sbyte4 cmpResult = -1;
    sbyte *pTcId = NULL;
    InitMocanaSetupInfo setupInfo = {0};

    setupInfo.flags = MOC_NO_AUTOSEED;
    status = DIGICERT_initialize(&setupInfo, &gpMocCtx);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    if (OK != status)
        goto exit;

#ifdef __ENABLE_DIGICERT_HW_SIMULATOR_TEST__
    status = (MSTATUS) HARDWARE_ACCEL_INIT();
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    if (OK != status)
        goto exit;
    status = (MSTATUS) HARDWARE_ACCEL_OPEN_CHANNEL(MOCANA_MSS, &gpHwAccelCtx);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    if (OK != status)
        goto exit;
#endif

    status = DIGICERT_readFile(RFC10073_COMPOSITE_TEST_VECTORS,
                               &pVectors, &vectorsLen);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    if (OK != status)
        goto exit;

    status = JSON_acquireContext(&pJsonCtx);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    if (OK != status)
        goto exit;

    status = JSON_parse(pJsonCtx, (const sbyte *) pVectors, vectorsLen, &numTokens);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    if (OK != status)
        goto exit;
    if (0 == numTokens)
    {
        retVal += UNITTEST_STATUS(__MOC_LINE__, ERR_JSON_PARSE_FAILED);
        goto exit;
    }

    status = JSON_getJsonStringValue(pJsonCtx, 0, "m", &pMessageB64, TRUE);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    if (OK != status)
        goto exit;

    status = BASE64_decodeMessage((const ubyte *) pMessageB64,
                                  (ubyte4) strlen(pMessageB64),
                                  &pMessage, &messageLen);
    DIGI_FREE((void **) &pMessageB64);
    pMessageB64 = NULL;
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    if (OK != status)
        goto exit;

    status = JSON_getJsonStringValue(pJsonCtx, 0, "ctx", &pContextB64, TRUE);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    if (OK != status)
        goto exit;

    status = BASE64_decodeMessage((const ubyte *) pContextB64,
                                  (ubyte4) strlen(pContextB64),
                                  &pContext, &contextLen);
    DIGI_FREE((void **) &pContextB64);
    pContextB64 = NULL;
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    if (OK != status)
        goto exit;

    status = JSON_getJsonArrayValue(
        pJsonCtx, 0, "tests", &testsNdx, &testsToken, TRUE);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    if (OK != status)
        goto exit;
    numTests = testsToken.elemCnt;
    vectorNdx = testsNdx + 1;

    for (i = 0; i < numTests; ++i)
    {
        status = JSON_getToken(pJsonCtx, vectorNdx, &testToken);
        retVal += UNITTEST_STATUS(__MOC_LINE__, status);
        if (OK != status)
            goto exit;
        if (JSON_Object != testToken.type)
        {
            retVal += UNITTEST_STATUS(__MOC_LINE__, ERR_JSON_UNEXPECTED_TYPE);
            goto exit;
        }

        status = JSON_getLastIndexInObject(pJsonCtx, vectorNdx, &lastNdx);
        retVal += UNITTEST_STATUS(__MOC_LINE__, status);
        if (OK != status)
            goto exit;

        status = JSON_getJsonStringValue(
            pJsonCtx, vectorNdx, "tcId", &pTcId, TRUE);
        retVal += UNITTEST_STATUS(__MOC_LINE__, status);
        if (OK != status)
            goto exit;

        status = DIGI_MEMCMP(pTcId, "id-MLDSA", 8, &cmpResult);
        retVal += UNITTEST_STATUS(__MOC_LINE__, status);
        if (OK != status)
        {
            DIGI_FREE((void **) &pTcId);
            pTcId = NULL;
            goto exit;
        }
        if (0 == cmpResult)
        {
            retVal += testCompositeVector(
                pJsonCtx, vectorNdx, pMessage, messageLen, pContext,
                contextLen, (int) (i + 1));
            ++vectorCount;
        }
        DIGI_FREE((void **) &pTcId);
        pTcId = NULL;
        vectorNdx = lastNdx + 1;
    }

    retVal += UNITTEST_INT(__MOC_LINE__, vectorCount, 16);

exit:
    if (NULL != pContextB64)
        DIGI_FREE((void **) &pContextB64);
    if (NULL != pContext)
        DIGI_FREE((void **) &pContext);
    if (NULL != pJsonCtx)
        JSON_releaseContext(&pJsonCtx);
    if (NULL != pVectors)
        DIGI_FREE((void **) &pVectors);
    if (NULL != pMessage)
        DIGI_FREE((void **) &pMessage);
    if (NULL != pMessageB64)
        DIGI_FREE((void **) &pMessageB64);
    if (NULL != pTcId)
        DIGI_FREE((void **) &pTcId);

#ifdef __ENABLE_DIGICERT_HW_SIMULATOR_TEST__
    if (NULL != gpHwAccelCtx)
        HARDWARE_ACCEL_CLOSE_CHANNEL(MOCANA_MSS, &gpHwAccelCtx);
    HARDWARE_ACCEL_UNINIT();
#endif
    if (NULL != gpMocCtx)
    {
        status = DIGICERT_free(&gpMocCtx);
        retVal += UNITTEST_STATUS(__MOC_LINE__, status);
    }
    return retVal;
}

#else

int crypto_interface_qs_composite_test_init()
{
    return 0;
}

#endif
