/*
 * crypto_interface_qs_sig_test.c
 *
 * test cases for crypto interface API crypto_interface_qs_sig.c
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
#include "../../crypto/mocasym.h"
#include "../../crypto/ecc_edwards_keys.h"
#include "../../crypto/pqc/pqc_ser.h"
#include "../../crypto_interface/crypto_interface_priv.h"
#include "../../crypto_interface/cryptointerface.h"
#include "../../crypto_interface/crypto_interface_qs_sig.h"
#include "../../crypto_interface/crypto_interface_ecc.h"
#include "../../crypto_interface/crypto_interface_qs_composite.h"
#include "../../crypto/asn1cert.h"
#include "../../crypto/pubcrypto_data.h"
#include "../../crypto/ca_mgmt.h"
#include "../../asn1/parseasn1.h"
#include "../../asn1/parsecert.h"
#include "../../common/memfile.h"
#include "../../common/tree.h"

#include "../../../unit_tests/unittest.h"
#include "../../../unit_tests/unittest_utils.h"

/* can remove the sig_oqs flag once our own implementations exist */
#if defined(__ENABLE_DIGICERT_PQC_SIG__)

static MocCtx gpMocCtx = NULL;

#ifdef __ENABLE_DIGICERT_HW_SIMULATOR_TEST__
static void *gpHwAccelCtx = NULL;
#endif

/*---------------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_PQC_SIG_STREAMING__
static int signVerifyComposite(int hint, AsymmetricKey *pSignKey, AsymmetricKey *pVerKey)
{
    MSTATUS status = OK;
    int retVal = 0;
    ubyte4 vStatus = 1;

    ubyte *pSig = NULL;
    ubyte4 sigLen = 0;
    ubyte pData[500];
    ubyte4 dataLen = 500;
    ubyte pPreHashedMessage[64];
    ubyte4 preHashedMessageLen = 0;

    sbyte4 i = 0;
    for (i = 0; i < dataLen; i++)
        pData[i] = (ubyte) (47 * (i + 1 + 2*hint)) & 0xff;

    status = CRYPTO_INTERFACE_QS_compositePreHashMessage(
        MOC_ASYM(gpHwAccelCtx) pSignKey, pData, dataLen,
        pPreHashedMessage, sizeof(pPreHashedMessage), &preHashedMessageLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_compositeGetSigLen(MOC_ASYM(gpHwAccelCtx) pSignKey, &sigLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = DIGI_MALLOC((void **) &pSig, sigLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
       goto exit;
    
    status = CRYPTO_INTERFACE_QS_compositeSign(
        MOC_ASYM(gpHwAccelCtx) pSignKey, RANDOM_rngFun, g_pRandomContext,
        NULL, 0,
        pPreHashedMessage, preHashedMessageLen, pSig, sigLen, &sigLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
       goto exit;

    /* EdDSA requires key to be marked public for verify, for testing purposes make sure it is */
    if (pVerKey->clAlg == cid_EC_Ed25519 || pVerKey->clAlg == cid_EC_Ed448)
    {
        ((edECCKey *) (pVerKey->key.pECC->pEdECCKey))->isPrivate = 0;
    }

    status = CRYPTO_INTERFACE_QS_compositeVerify(
        MOC_ASYM(gpHwAccelCtx) pVerKey, NULL, 0, pPreHashedMessage,
        preHashedMessageLen, pSig, sigLen, &vStatus);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
       goto exit;

    if (vStatus)
    {
        retVal += UNITTEST_STATUS(hint, -1);
        goto exit;
    }

    pPreHashedMessage[0]++;
    status = CRYPTO_INTERFACE_QS_compositeVerify(
        MOC_ASYM(gpHwAccelCtx) pVerKey, NULL, 0, pPreHashedMessage,
        preHashedMessageLen, pSig, sigLen, &vStatus);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK == status && !vStatus)
    {
        retVal += UNITTEST_STATUS(hint, -1);
        goto exit;
    }
    pPreHashedMessage[0]--;

    /* Negative test, change a byte of the ML-DSA signature. */
    pSig[5]++;
    status = CRYPTO_INTERFACE_QS_compositeVerify(
        MOC_ASYM(gpHwAccelCtx) pVerKey, NULL, 0, pPreHashedMessage,
        preHashedMessageLen, pSig, sigLen, &vStatus);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK == status && !vStatus)
    {
        retVal += UNITTEST_STATUS(hint, -1);
        goto exit;
    }
    pSig[5]--;

    /* Negative test, change the final component signature byte. */
    pSig[sigLen - 1]++;
    status = CRYPTO_INTERFACE_QS_compositeVerify(
        MOC_ASYM(gpHwAccelCtx) pVerKey, NULL, 0, pPreHashedMessage,
        preHashedMessageLen, pSig, sigLen, &vStatus);
    if (OK == status && !vStatus)
    {
        retVal += UNITTEST_STATUS(hint, -1);
        goto exit;
    }

exit:

    /* set the pVerKey back to private for eddsa (just in case cleanup needs it to be correct) */
    if (pVerKey->clAlg == cid_EC_Ed25519 || pVerKey->clAlg == cid_EC_Ed448)
    {
        ((edECCKey *) (pVerKey->key.pECC->pEdECCKey))->isPrivate = 1;
    }

    if (NULL != pSig)
    {
        status = DIGI_FREE((void **)&pSig);
        retVal += UNITTEST_STATUS(hint, status);
    }

    (void) DIGI_MEMSET(pPreHashedMessage, 0, sizeof(pPreHashedMessage));

    return retVal;
}

/*---------------------------------------------------------------------------*/

static int hybridSerializationTest(int hint, AsymmetricKey *pKey)
{
    MSTATUS status = OK;
    int retVal = 0;
    sbyte4 cmpResult = -1;
    AsymmetricKey key2 = {0};

    ubyte *pSerializedKey1 = NULL;
    ubyte4 serializedKey1Len = 0;
    ubyte *pSerializedKey2 = NULL;
    ubyte4 serializedKey2Len = 0;

    status = CRYPTO_initAsymmetricKey(&key2);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_serializeAsymKey(
        MOC_ASYM(gpHwAccelCtx) pKey, privateKeyInfoDer, &pSerializedKey1, &serializedKey1Len);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_deserializeAsymKey(
        MOC_ASYM(gpHwAccelCtx) pSerializedKey1, serializedKey1Len, NULL, &key2);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_serializeAsymKey(
        MOC_ASYM(gpHwAccelCtx) &key2, privateKeyInfoDer, &pSerializedKey2, &serializedKey2Len);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    if (serializedKey1Len != serializedKey2Len)
    {
        retVal += UNITTEST_STATUS(hint, ERR_CMP);
        goto exit;
    }

    status = DIGI_MEMCMP(pSerializedKey1, pSerializedKey2, serializedKey1Len, &cmpResult);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;
    if (0 != cmpResult)
    {
        retVal += UNITTEST_STATUS(hint, ERR_CMP);
        goto exit;
    }

    retVal += signVerifyComposite(hint, pKey, pKey);
    retVal += signVerifyComposite(hint, &key2, pKey);

exit:

    CRYPTO_uninitAsymmetricKey(&key2, NULL);

    if (NULL != pSerializedKey1)
        DIGI_FREE((void **) &pSerializedKey1);

    if (NULL != pSerializedKey2)
        DIGI_FREE((void **) &pSerializedKey2);

    return retVal;
}

static int hybridCertificateTest(int hint, AsymmetricKey *pKey)
{
    MSTATUS status = OK;
    int retVal = 0;
    AsymmetricKey publicKey = {0};
    ubyte *pCertificate = NULL;
    ubyte4 certificateLen = 0;
    MemFile memFile;
    CStream cs;
    ASN1_ITEMPTR pCertRoot = NULL;
    ASN1_ITEMPTR pCertSequence = NULL;
    ASN1_ITEMPTR pKeyUsage = NULL;
    ubyte originalKeyUsage = 0;
    ubyte oid[MAX_PQC_OID_LEN] = {0};
    ubyte expectedOid[] = {8, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0};
    ubyte4 qsAlg = 0;
    sbyte4 compare = 0;

    static nameAttr name =
        { commonName_OID, 0, (ubyte *) "composite-test", 14 };
    static relativeDN rdn = { &name, 1 };
    static certDistinguishedName subject =
        { &rdn, 1, (sbyte *) "250101000000Z", (sbyte *) "491231235959Z" };
    certExtensions extensions = {0};

    status = CRYPTO_initAsymmetricKey(&publicKey);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_getAlg(pKey->pQsCtx, &qsAlg);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;
    status = CRYPTO_getHybridAlgoOID(pKey->clAlg, qsAlg, oid);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;
    expectedOid[8] = (60 == hint) ? 37 : ((63 == hint) ? 40 : 51);
    status = DIGI_MEMCMP(oid, expectedOid, sizeof(expectedOid), &compare);
    retVal += UNITTEST_STATUS(hint, status);
    retVal += UNITTEST_INT(hint, compare, 0);
    if (OK != status || 0 != compare)
        goto exit;

    extensions.hasKeyUsage = TRUE;
    extensions.keyUsage = (1u << 0) | (1u << 2);
    status = ASN1CERT_generateSelfSignedCertificate(
        MOC_ASYM(gpHwAccelCtx) pKey, &subject, ht_none, &extensions,
        RANDOM_rngFun, g_pRandomContext, &pCertificate, &certificateLen);
    if (ERR_INVALID_INPUT != status)
    {
        retVal += UNITTEST_STATUS(hint, ERR_INVALID_INPUT);
        goto exit;
    }

    extensions.keyUsage = (1u << 0);
    status = ASN1CERT_generateSelfSignedCertificate(
        MOC_ASYM(gpHwAccelCtx) pKey, &subject, ht_none, &extensions,
        RANDOM_rngFun, g_pRandomContext, &pCertificate, &certificateLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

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
        MOC_ASYM(gpHwAccelCtx) pCertSequence, cs, &publicKey);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = X509_verifySignature(MOC_ASYM(gpHwAccelCtx) pCertSequence, cs, &publicKey);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    retVal += signVerifyComposite(hint, pKey, &publicKey);

    status = X509_getCertificateKeyUsage(pCertSequence, cs, &pKeyUsage);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    if (NULL == pKeyUsage || 0 == pKeyUsage->length ||
        pKeyUsage->dataOffset < 0 || (ubyte4) pKeyUsage->dataOffset >= certificateLen)
    {
        retVal += UNITTEST_STATUS(hint, ERR_CERT_INVALID_STRUCT);
        goto exit;
    }

    originalKeyUsage = pCertificate[pKeyUsage->dataOffset];
    pCertificate[pKeyUsage->dataOffset] = 0x20; /* keyEncipherment is prohibited for composite keys */
    status = X509_setKeyFromSubjectPublicKeyInfo(
        MOC_ASYM(gpHwAccelCtx) pCertSequence, cs, &publicKey);
    pCertificate[pKeyUsage->dataOffset] = originalKeyUsage;
    if (ERR_CERT_INVALID_CERT_POLICY != status)
    {
        retVal += UNITTEST_STATUS(hint, ERR_CERT_INVALID_CERT_POLICY);
        goto exit;
    }

exit:
    if (NULL != pCertRoot)
        TREE_DeleteTreeItem((TreeItem *) pCertRoot);
    if (NULL != pCertificate)
        DIGI_FREE((void **) &pCertificate);
    CRYPTO_uninitAsymmetricKey(&publicKey, NULL);

    return retVal;
}
#endif

/* TODO uncomment and fix (ie add RSA) once pubkeys are supported */
#if 0
static int hybridPubKeySerializationTest(int hint, char *pKeyFile)
{
    MSTATUS status;

    int retVal = 0;
    ubyte4 res = 1;
    AsymmetricKey key1;
    AsymmetricKey key2;

    ubyte *pSerializedKey1 = NULL;
    ubyte4 serializedKey1Len;

    MEccKeyTemplate template1 = {0};
    MEccKeyTemplate template2 = {0};
    ubyte *pKeyBlob = NULL;
    ubyte4 keyBlobLen;

    status = CRYPTO_initAsymmetricKey(&key1);
    if (OK != status)
        goto exit;

    status = CRYPTO_initAsymmetricKey(&key2);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = DIGICERT_readFile(pKeyFile, &pKeyBlob, &keyBlobLen);
    if (OK != status)
        goto exit;

    status = CRYPTO_deserializeAsymKey(MOC_ASYM(gpHwAccelCtx) pKeyBlob, keyBlobLen, NULL, &key1);
    if (OK != status)
        goto exit;

    status = CRYPTO_serializeAsymKey(MOC_ASYM(gpHwAccelCtx) &key1, publicKeyInfoDer, &pSerializedKey1, &serializedKey1Len);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_deserializeAsymKey(MOC_ASYM(gpHwAccelCtx) pSerializedKey1, serializedKey1Len, NULL, &key2);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_EC_getKeyParametersAllocAux(MOC_ECC(gpHwAccelCtx)
        key1.key.pECC, &template1, MOC_GET_PUBLIC_KEY_DATA);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_EC_getKeyParametersAllocAux(MOC_ECC(gpHwAccelCtx)
        key2.key.pECC, &template2, MOC_GET_PUBLIC_KEY_DATA);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    res = -1;
    status = DIGI_MEMCMP(template1.pPublicKey, template2.pPublicKey, template2.publicKeyLen, &res);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    if (0 != res)
    {
        status = ERR_CMP;
        retVal += UNITTEST_STATUS(hint, status);
        goto exit;
    }

    retVal += compareTwoKeys(&key1, &key2, hint);
    retVal += negativeTestEcc(&key1, &key2, hint);
    retVal += negativeTestQs(&key1, &key2, hint);
exit:
    CRYPTO_INTERFACE_EC_freeKeyTemplateAux(NULL, &template1);
    CRYPTO_INTERFACE_EC_freeKeyTemplateAux(NULL, &template2);
    CRYPTO_uninitAsymmetricKey(&key1, NULL);
    CRYPTO_uninitAsymmetricKey(&key2, NULL);

    if (NULL != pSerializedKey1)
        DIGI_FREE((void **) &pSerializedKey1);

    if (NULL != pKeyBlob)
        DIGI_FREE((void **) &pKeyBlob);

    return retVal;
}
#endif

static int testGetSetPrivKey(ubyte4 cipher)
{
    MSTATUS status = OK;
    int retVal = 0;
    ubyte4 vStatus = 1;
    int hint = cipher;

    QS_CTX *pCtx1 = NULL;
    QS_CTX *pCtx2 = NULL;
    
    ubyte *pPri = NULL;
    ubyte4 priLen = 0;

    ubyte *pSig = NULL;
    ubyte4 sigLen = 0;

    ubyte pData[100];
    ubyte4 dataLen = 100;

    sbyte4 i = 0;

    /* set the data to random looking data */
    for (i = 0; i < dataLen; i++)
        pData[i] = (ubyte) (47 * (i + 1 + 2*hint)) & 0xff;

    /* Party 1 Begins */
    status = CRYPTO_INTERFACE_QS_newCtx(MOC_HASH(gpHwAccelCtx) &pCtx1, cipher);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_generateKeyPair(MOC_HASH(gpHwAccelCtx) pCtx1, RANDOM_rngFun, g_pRandomContext);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    /* We get and set the private key in another context and then roundtrip */
    status = CRYPTO_INTERFACE_QS_getPrivateKeyAlloc(pCtx1, &pPri, &priLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_newCtx(MOC_HASH(gpHwAccelCtx) &pCtx2, cipher);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_setPrivateKey(pCtx2, pPri, priLen);    
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    /* party 2 signs the message */
    status = CRYPTO_INTERFACE_QS_SIG_signAlloc(MOC_HASH(gpHwAccelCtx) pCtx2, RANDOM_rngFun, g_pRandomContext, pData, dataLen, &pSig, &sigLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    /* party 1 verifies the message, use original ctx */
    status = CRYPTO_INTERFACE_QS_SIG_verify(MOC_HASH(gpHwAccelCtx) pCtx1, pData, dataLen, pSig, sigLen, &vStatus);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    if (vStatus)
    {
        retVal += UNITTEST_STATUS(hint, -1); /* force error */
        goto exit;
    }

exit:

    status = CRYPTO_INTERFACE_QS_deleteCtx(&pCtx1);
    retVal += UNITTEST_STATUS(hint, status);

    status = CRYPTO_INTERFACE_QS_deleteCtx(&pCtx2);
    retVal += UNITTEST_STATUS(hint, status);

    if (NULL != pPri)
    {
        status = DIGI_FREE((void **)&pPri);
        retVal += UNITTEST_STATUS(hint, status);
    }

    if (NULL != pSig)
    {
        status = DIGI_FREE((void **)&pSig);
        retVal += UNITTEST_STATUS(hint, status);
    }

    return retVal;
}

static int testSig(ubyte4 cipher, ubyte *pContextStr, ubyte4 contextStrLen, byteBoolean stream)
{
    MSTATUS status = OK;
    int retVal = 0;
    ubyte4 vStatus = 1;
    int hint = cipher;

    QS_CTX *pCtx1 = NULL;
    QS_CTX *pCtx2 = NULL;

    QS_CTX *pClone1 = NULL;
    QS_CTX *pClone2 = NULL;

    ubyte *pPub = NULL;
    ubyte4 pubLen = 0;

    ubyte *pSig = NULL;
    ubyte4 sigLen = 0;

    ubyte pData[500];
    ubyte4 dataLen = 500;

    sbyte4 i = 0;

    /* set the data to random looking data */
    for (i = 0; i < dataLen; i++)
        pData[i] = (ubyte) (47 * (i + 1 + 2*hint)) & 0xff;

    /* Party 1 Begins */
    status = CRYPTO_INTERFACE_QS_newCtx(MOC_HASH(gpHwAccelCtx) &pCtx1, cipher);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_generateKeyPair(MOC_HASH(gpHwAccelCtx) pCtx1, RANDOM_rngFun, g_pRandomContext);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_getPublicKeyAlloc(pCtx1, &pPub, &pubLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    /* Public key gets sent to party 2 */
    status = CRYPTO_INTERFACE_QS_newCtx(MOC_HASH(gpHwAccelCtx) &pCtx2, cipher);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_setPublicKey(pCtx2, pPub, pubLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    /* Make clones for testing clones */
    status = CRYPTO_INTERFACE_QS_cloneCtx(&pClone1, pCtx1);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_cloneCtx(&pClone2, pCtx2);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

#ifdef __ENABLE_DIGICERT_PQC_SIG_STREAMING__
    if (stream)
    {
        status = CRYPTO_INTERFACE_QS_SIG_getSignatureLen(pCtx1, &sigLen);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;        

        status = DIGI_MALLOC((void **) &pSig, sigLen);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_QS_SIG_streamingInit(pCtx1, TRUE, 0, pContextStr, contextStrLen);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_QS_SIG_streamingUpdate(pCtx1, pData, 200);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_QS_SIG_streamingUpdate(pCtx1, pData + 200, 200);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_QS_SIG_streamingUpdate(pCtx1, pData + 400, dataLen - 400);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_QS_SIG_streamingSignFinal(pCtx1, RANDOM_rngFun, g_pRandomContext, pSig, sigLen, &sigLen);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_QS_SIG_streamingInit(pCtx2, TRUE, 0, pContextStr, contextStrLen);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;
    
        status = CRYPTO_INTERFACE_QS_SIG_streamingUpdate(pCtx2, pData, 200);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_QS_SIG_streamingUpdate(pCtx2, pData + 200, 200);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_QS_SIG_streamingUpdate(pCtx2, pData + 400, dataLen - 400);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_QS_SIG_streamingVerifyFinal(pCtx2, pSig, sigLen, &vStatus);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;
    }
    else
#endif
    {
        /* party 1 signs the message */
        status = CRYPTO_INTERFACE_QS_SIG_signAlloc(MOC_HASH(gpHwAccelCtx) pCtx1, RANDOM_rngFun, g_pRandomContext, pData, dataLen, &pSig, &sigLen);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        /* party 2 verifies the message, use original ctx */
        status = CRYPTO_INTERFACE_QS_SIG_verify(MOC_HASH(gpHwAccelCtx) pCtx2, pData, dataLen, pSig, sigLen, &vStatus);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;
    }

    if (vStatus)
    {
        retVal += UNITTEST_STATUS(hint, -1); /* force error */
        goto exit;
    }

    if (0 == contextStrLen)
    {
        /* party 2 verifies the message, use clone ctx */
        status = CRYPTO_INTERFACE_QS_SIG_verify(MOC_HASH(gpHwAccelCtx) pClone2, pData, dataLen, pSig, sigLen, &vStatus);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        if (vStatus)
        {
            retVal += UNITTEST_STATUS(hint, -1); /* force error */
            goto exit;
        }

        /* reset signature and now use pClone1 */
        status = DIGI_MEMSET_FREE(&pSig, sigLen);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        /* party 1 signs the message */
        status = CRYPTO_INTERFACE_QS_SIG_signAlloc(MOC_HASH(gpHwAccelCtx) pClone1, RANDOM_rngFun, g_pRandomContext, pData, dataLen, &pSig, &sigLen);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        /* party 2 verifies the message, use original ctx */
        status = CRYPTO_INTERFACE_QS_SIG_verify(MOC_HASH(gpHwAccelCtx) pCtx2, pData, dataLen, pSig, sigLen, &vStatus);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        if (vStatus)
        {
            retVal += UNITTEST_STATUS(hint, -1); /* force error */
            goto exit;
        }

        /* party 2 verifies the message, use clone ctx */
        status = CRYPTO_INTERFACE_QS_SIG_verify(MOC_HASH(gpHwAccelCtx) pClone2, pData, dataLen, pSig, sigLen, &vStatus);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        if (vStatus)
        {
            retVal += UNITTEST_STATUS(hint, -1); /* force error */
            goto exit;
        }

        /* Negative test, change the message */

        pData[0] ^= 0xff;

        status = CRYPTO_INTERFACE_QS_SIG_verify(MOC_HASH(gpHwAccelCtx) pCtx2, pData, dataLen, pSig, sigLen, &vStatus);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        if (!vStatus)
        {
            retVal += UNITTEST_STATUS(hint, -1); /* force error */
            goto exit;
        }

        /* Negative test, put the message back, change the signature */

        pData[0] ^= 0xff;
        pSig[0] ^= 0xff;

        status = CRYPTO_INTERFACE_QS_SIG_verify(MOC_HASH(gpHwAccelCtx) pCtx2, pData, dataLen, pSig, sigLen, &vStatus);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        if (!vStatus)
        {
            retVal += UNITTEST_STATUS(hint, -1); /* force error */
            goto exit;
        }
    }

exit:

    status = CRYPTO_INTERFACE_QS_deleteCtx(&pCtx1);
    retVal += UNITTEST_STATUS(hint, status);

    status = CRYPTO_INTERFACE_QS_deleteCtx(&pCtx2);
    retVal += UNITTEST_STATUS(hint, status);

    status = CRYPTO_INTERFACE_QS_deleteCtx(&pClone1);
    retVal += UNITTEST_STATUS(hint, status);

    status = CRYPTO_INTERFACE_QS_deleteCtx(&pClone2);
    retVal += UNITTEST_STATUS(hint, status);

    if (NULL != pPub)
    {
        status = DIGI_FREE((void **)&pPub);
        retVal += UNITTEST_STATUS(hint, status);
    }

    if (NULL != pSig)
    {
        status = DIGI_FREE((void **)&pSig);
        retVal += UNITTEST_STATUS(hint, status);
    }

    return retVal;
}

/*----------------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_PQC_SIG_STREAMING__
static int testSigPreHashMode(ubyte4 cipher, ubyte digestId, ubyte *pContextStr, ubyte4 contextStrLen)
{
    MSTATUS status = OK;
    int retVal = 0;
    ubyte4 vStatus = 1;
    int hint = cipher;

    QS_CTX *pCtx1 = NULL;
    QS_CTX *pCtx2 = NULL;

    ubyte *pSig = NULL;
    ubyte4 sigLen = 0;

    ubyte *pPub = NULL;
    ubyte4 pubLen = 0;

    ubyte pData[64];
    ubyte4 dataLen = 32;

    sbyte4 i = 0;

    if (ht_sha512 == digestId || ht_shake256 == digestId)
        dataLen = 64;

    /* set the data to random looking data */
    for (i = 0; i < dataLen; i++)
        pData[i] = (ubyte) (47 * (i + 1 + 2*hint)) & 0xff;

    /* Party 1 Begins */
    status = CRYPTO_INTERFACE_QS_newCtx(MOC_HASH(gpHwAccelCtx) &pCtx1, cipher);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_generateKeyPair(MOC_HASH(gpHwAccelCtx) pCtx1, RANDOM_rngFun, g_pRandomContext);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_getPublicKeyAlloc(pCtx1, &pPub, &pubLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    /* Public key gets sent to party 2 */
    status = CRYPTO_INTERFACE_QS_newCtx(MOC_HASH(gpHwAccelCtx) &pCtx2, cipher);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_setPublicKey(pCtx2, pPub, pubLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    /* party 1 signs the message, get sigLen and alloc buffer first */
    status = CRYPTO_INTERFACE_QS_SIG_getSignatureLen(pCtx1, &sigLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;   

    status = DIGI_MALLOC((void **) &pSig, sigLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;    

    status = CRYPTO_INTERFACE_QS_SIG_signDigest(MOC_HASH(gpHwAccelCtx) pCtx1, RANDOM_rngFun, g_pRandomContext, digestId, pData, dataLen, pSig, sigLen, &sigLen);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    /* party 2 verifies the message, use original ctx */
    status = CRYPTO_INTERFACE_QS_SIG_verifyDigest(MOC_HASH(gpHwAccelCtx) pCtx2, digestId, pData, dataLen, pSig, sigLen, &vStatus);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    if (vStatus)
    {
        retVal += UNITTEST_STATUS(hint, -1); /* force error */
        goto exit;
    }

exit:
    status = CRYPTO_INTERFACE_QS_deleteCtx(&pCtx1);
    retVal += UNITTEST_STATUS(hint, status);

    status = CRYPTO_INTERFACE_QS_deleteCtx(&pCtx2);
    retVal += UNITTEST_STATUS(hint, status);

    if (NULL != pPub)
    {
        status = DIGI_FREE((void **)&pPub);
        retVal += UNITTEST_STATUS(hint, status);
    }

    if (NULL != pSig)
    {
        status = DIGI_FREE((void **)&pSig);
        retVal += UNITTEST_STATUS(hint, status);
    }

    return retVal;
}

static int testCompositeSig(ubyte4 compositeAlgByte, ubyte4 qsAlg, ubyte4 clAlg)
{
    MSTATUS status = OK;
    int retVal = 0;
    ubyte4 vStatus = 1;
    int hint = compositeAlgByte;

    AsymmetricKey key = {0};
    QS_CTX *pCtx = NULL;

    status = CRYPTO_INTERFACE_QS_newCtx(MOC_HASH(gpHwAccelCtx) &pCtx, qsAlg);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_generateKeyPair(MOC_HASH(gpHwAccelCtx) pCtx, RANDOM_rngFun, g_pRandomContext);
    retVal += UNITTEST_STATUS(hint, status);
    if (OK != status)
        goto exit;

    if (clAlg < cid_RSA_2048_PKCS15) /* ECC */
    {
        status = CRYPTO_INTERFACE_EC_generateKeyPairAlloc(MOC_ECC(gpHwAccelCtx) clAlg, (void **) &key.key.pECC, RANDOM_rngFun, g_pRandomContext, akt_ecc, NULL);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;
    }
    else
    {
        ubyte4 keySize = 2048;

        if (clAlg == cid_RSA_3072_PKCS15 || clAlg == cid_RSA_3072_PSS)
            keySize = 3072;
        else if (clAlg == cid_RSA_4096_PKCS15 || clAlg == cid_RSA_4096_PSS)
            keySize = 4096;

        status = CRYPTO_createRSAKey(&key, NULL);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_RSA_generateKey (MOC_RSA(gpHwAccelCtx) g_pRandomContext, key.key.pRSA, keySize, NULL);
        retVal += UNITTEST_STATUS(hint, status);
        if (OK != status)
            goto exit;
    }

    /* change key type */
    key.type = akt_hybrid;
    key.clAlg = clAlg;
    key.pQsCtx = pCtx; pCtx = NULL;
 
    retVal += hybridSerializationTest(hint, &key);

    if (compositeAlgByte == 60 || compositeAlgByte == 63 || compositeAlgByte == 74)
        retVal += hybridCertificateTest(hint, &key);

exit:

    status = CRYPTO_uninitAsymmetricKey(&key, NULL);
    retVal += UNITTEST_STATUS(hint, status);

    if (NULL != pCtx)
    {
        status = CRYPTO_INTERFACE_QS_deleteCtx(&pCtx);
        retVal += UNITTEST_STATUS(hint, status);
    }

    return retVal;
}
#endif /* __ENABLE_DIGICERT_PQC_SIG_STREAMING__ */
#endif /* __ENABLE_DIGICERT_PQC_SIG__ */

/*----------------------------------------------------------------------------*/

int crypto_interface_qs_sig_test_init()
{
    int retVal = 0;

#if defined(__ENABLE_DIGICERT_PQC_SIG__)
    MSTATUS status;
    int i;
    ubyte pLongCtx[255] = {0xff, 0xfe, 0xfd, 0xfc, /* rest 0x00 ok */ };

    InitMocanaSetupInfo setupInfo = {0};
    /**********************************************************
     *************** DO NOT USE MOC_NO_AUTOSEED ***************
     ***************** in any production code. ****************
     **********************************************************/
    setupInfo.flags = MOC_NO_AUTOSEED;

    status = DIGICERT_initialize(&setupInfo, &gpMocCtx);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);

#ifdef __ENABLE_DIGICERT_HW_SIMULATOR_TEST__
    status = (MSTATUS) HARDWARE_ACCEL_INIT();
    if (OK != status)
    {
        retVal = 1;
        goto exit;
    }

    status = (MSTATUS) HARDWARE_ACCEL_OPEN_CHANNEL(MOCANA_MSS, &gpHwAccelCtx);
    if (OK != status)
    {
        retVal = 1;
        goto exit;
    }
#endif

    /* for oqs this tests rountrip of dilithium,
       not ml-dsa, and pre-hash and context will be ignored */
    retVal += testSig(cid_PQC_MLDSA_44, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_MLDSA_65, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_MLDSA_87, NULL, 0, FALSE);

#ifdef __ENABLE_DIGICERT_PQC_SIG_STREAMING__
    retVal += testSig(cid_PQC_MLDSA_44, NULL, 0, TRUE);
    retVal += testSig(cid_PQC_MLDSA_65, NULL, 0, TRUE);
    retVal += testSig(cid_PQC_MLDSA_87, NULL, 0, TRUE);
    retVal += testSig(cid_PQC_MLDSA_44, pLongCtx, 255, TRUE);
    retVal += testSig(cid_PQC_MLDSA_65, (ubyte *) "My Signer", 9, TRUE);
    retVal += testSig(cid_PQC_MLDSA_87, (ubyte *) "A", 1, TRUE);
#endif

    retVal += testGetSetPrivKey(cid_PQC_MLDSA_44);
    retVal += testGetSetPrivKey(cid_PQC_MLDSA_65);
    retVal += testGetSetPrivKey(cid_PQC_MLDSA_87);

#ifdef __ENABLE_DIGICERT_PQC_SIG_STREAMING__
    retVal += testSigPreHashMode(cid_PQC_MLDSA_44, ht_sha256, NULL, 0);
    retVal += testSigPreHashMode(cid_PQC_MLDSA_44, ht_sha512, pLongCtx, 255);
    retVal += testSigPreHashMode(cid_PQC_MLDSA_44, ht_shake128, (ubyte *) "My Signer", 9);

    /* For 65 and 87 digest needs to be at least 384 or 512 bit outputs, sha512 is only option */
    retVal += testSigPreHashMode(cid_PQC_MLDSA_65, ht_sha512, pLongCtx, 1);
    retVal += testSigPreHashMode(cid_PQC_MLDSA_87, ht_sha512, NULL, 0);
#endif

#ifdef __ENABLE_DIGICERT_SIG_OQS_FALCON__
    retVal += testSig(cid_PQC_FNDSA_512, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_FNDSA_1024, NULL, 0, FALSE);
#endif

    retVal += testSig(cid_PQC_SLHDSA_SHA2_128F, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_SLHDSA_SHAKE_128F, NULL, 0, FALSE);
#ifndef __ENABLE_DIGICERT_UNITTEST_CI_QUICKTEST__
    retVal += testSig(cid_PQC_SLHDSA_SHA2_128S, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_SLHDSA_SHAKE_128S, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_SLHDSA_SHA2_192S, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_SLHDSA_SHA2_192F, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_SLHDSA_SHAKE_192S, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_SLHDSA_SHAKE_192F, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_SLHDSA_SHA2_256S, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_SLHDSA_SHA2_256F, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_SLHDSA_SHAKE_256S, NULL, 0, FALSE);
    retVal += testSig(cid_PQC_SLHDSA_SHAKE_256F, NULL, 0, FALSE);
#endif

/* TODO can be uncommented once the proper pre hash mode APIs are added to SLHDSA
    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHA2_128S, ht_shake128, "My Signer", 9);
    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHA2_128F, ht_sha256, NULL, 0);
    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHAKE_128S, ht_sha512, pLongCtx, 255);
    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHAKE_128F, ht_shake256, "My Signer", 9);

    /* for 192 and 256 bit security strengths we can only use 512 bit hash outputs 
    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHA2_192S, ht_sha512, pLongCtx, 255);
    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHA2_192F, ht_shake256, "1", 1);
    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHAKE_192S, ht_sha512, NULL, 0);
    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHAKE_192F, ht_shake256, "My Signer", 9);

    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHA2_256S, ht_shake256, pLongCtx, 255);
    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHA2_256F, ht_sha512, "1", 1);
    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHAKE_256S, ht_shake256, NULL, 0);
    retVal += testSigPreHashMode(cid_PQC_SLHDSA_SHAKE_256F, ht_sha512, pLongCtx, 255); */

    /* once we checkout oqs with mldsa we can remove this ifndef */
#ifndef __ENABLE_DIGICERT_SIG_OQS_DILITHIUM__
#ifdef __ENABLE_DIGICERT_PQC_SIG_STREAMING__
    retVal += testCompositeSig(60, cid_PQC_MLDSA_44, cid_RSA_2048_PSS);
    retVal += testCompositeSig(61, cid_PQC_MLDSA_44, cid_RSA_2048_PKCS15);
    retVal += testCompositeSig(62, cid_PQC_MLDSA_44, cid_EC_Ed25519);
    retVal += testCompositeSig(63, cid_PQC_MLDSA_44, cid_EC_P256);

#ifndef __ENABLE_DIGICERT_UNITTEST_CI_QUICKTEST__
    retVal += testCompositeSig(64, cid_PQC_MLDSA_65, cid_RSA_3072_PSS);
    retVal += testCompositeSig(65, cid_PQC_MLDSA_65, cid_RSA_3072_PKCS15);
    retVal += testCompositeSig(66, cid_PQC_MLDSA_65, cid_RSA_4096_PSS);
    retVal += testCompositeSig(67, cid_PQC_MLDSA_65, cid_RSA_4096_PKCS15);
#endif
    retVal += testCompositeSig(68, cid_PQC_MLDSA_65, cid_EC_P256);
    retVal += testCompositeSig(69, cid_PQC_MLDSA_65, cid_EC_P384);
    retVal += testCompositeSig(71, cid_PQC_MLDSA_65, cid_EC_Ed25519);
    retVal += testCompositeSig(72, cid_PQC_MLDSA_87, cid_EC_P384);

    retVal += testCompositeSig(74, cid_PQC_MLDSA_87, cid_EC_Ed448);
#ifndef __ENABLE_DIGICERT_UNITTEST_CI_QUICKTEST__
    retVal += testCompositeSig(75, cid_PQC_MLDSA_87, cid_RSA_4096_PSS);
#endif
#endif
 /* retVal += hybridPubKeySerializationTest(255, "mldsa65_256.der"); */
#endif

exit:

#ifdef __ENABLE_DIGICERT_HW_SIMULATOR_TEST__
    HARDWARE_ACCEL_CLOSE_CHANNEL(MOCANA_MSS, &gpHwAccelCtx);
    HARDWARE_ACCEL_UNINIT();
#endif

    status = DIGICERT_free(&gpMocCtx);
    retVal += UNITTEST_STATUS(__MOC_LINE__, status);
#endif

    return retVal;
}
