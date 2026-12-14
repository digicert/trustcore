/*
 * serialhybrid.c
 *
 * Serialize Hybrid keys.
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

#include "../common/moptions.h"

#if defined(__ENABLE_DIGICERT_ECC__) && defined(__ENABLE_DIGICERT_PQC__)

#include "../common/mtypes.h"
#include "../common/mocana.h"
#include "../common/mdefs.h"
#include "../common/merrors.h"
#include "../common/mrtos.h"
#include "../common/tree.h"
#include "../common/absstream.h"
#include "../common/memfile.h"
#include "../common/mstdlib.h"
#include "../common/base64.h"

#include "../crypto/mocasym.h"
#include "../crypto/pubcrypto.h"
#include "../crypto/pubcrypto_data.h"
#include "../crypto/keyblob.h"
#include "../crypto/mocasymkeys/mocsw/commonrsa.h"
#include "../crypto/mocasymkeys/mocsw/commonecc.h"
#include "../crypto/pkcs_key.h"

#include "../asn1/oiddefs.h"
#include "../asn1/parseasn1.h"
#include "../asn1/mocasn1.h"

#include "../crypto_interface/crypto_interface_ecc.h"
#include "../crypto_interface/crypto_interface_qs.h"
#include "../crypto/ecc_edwards_keys.h"

/*
 * DER-encode a hybrid private key using the RFC-aligned PKCS#8 representation.
 *
 * High-level flow:
 *  1) Validate inputs and inspect the hybrid key components.
 *  2) Serialize the traditional key material (ECC/RSA) and related public data.
 *  3) Obtain PQ/seed bytes and construct composite private-key payload.
 *  4) Build AlgorithmIdentifier (composite OID) and wrap into PrivateKeyInfo.
 *  5) Return allocated DER buffer to caller; cleanup is centralized at exit.
 *
 * Ownership/contract:
 *  - On success, *ppEncoding receives an allocated DER buffer and *pEncodingLen
 *    receives its length.
 *  - On failure, outputs are left untouched/cleared by normal error handling.
 *  - Temporary sensitive buffers are wiped and freed before return.
 */
static MSTATUS DerEncodeHybridPrivateKeyAlloc(MOC_ASYM(hwAccelDescr hwAccelCtx) AsymmetricKey *pKey, ubyte **ppEncoding, ubyte4 *pEncodingLen)
{
    MSTATUS status = ERR_NULL_POINTER;
    ubyte version = 0;
    ubyte *pSeed = NULL;
    ubyte4 seedLen = 0;
    ubyte *pTradKey = NULL;
    ubyte4 tradKeyLen = 0;
    ubyte *pTradPub = NULL;
    ubyte *pRsaKeyInfo = NULL;
    ubyte4 rsaKeyInfoLen = 0;
    ubyte *pKeyData = NULL;
    ubyte4 keyDataLen = 0;
    ubyte *pAlgId = NULL;
    ubyte4 algIdLen = 0;
    ubyte *pCompositeKey = NULL;
    ubyte4 compositeKeyLen = 0;
    ubyte *pOid = NULL;
    ubyte4 oidLen = 0;
    ubyte *pDer = NULL;
    ubyte4 derLen = 0;
    ubyte4 qsAlgId = 0;
    ubyte4 curveId = 0;
    ubyte curveOid[MOP_MAX_ECC_CURVE_OID_LEN];
    ubyte4 curveOidLen = 0;
    intBoolean isPrivate = FALSE;
    MEccKeyTemplate keyTemplate = {0};
    MAsn1Element *pEcArray = NULL;
    MAsn1Element *pArray = NULL;

    MAsn1TypeAndCount ecTemplate[4] =
    {
        { MASN1_TYPE_SEQUENCE, 3 },
        { MASN1_TYPE_INTEGER, 0 },
        { MASN1_TYPE_OCTET_STRING, 0 },
        { MASN1_TYPE_OID | MASN1_EXPLICIT | 0, 0 }
    };

    MAsn1TypeAndCount pTemplate[5] =
    {
        { MASN1_TYPE_SEQUENCE, 3 },
        { MASN1_TYPE_INTEGER, 0 },
        { MASN1_TYPE_SEQUENCE, 1 },
        { MASN1_TYPE_OID, 0 },
        { MASN1_TYPE_OCTET_STRING, 0 }
    };

    if (NULL == pKey || NULL == ppEncoding || NULL == pEncodingLen)
        goto exit;

    status = CRYPTO_INTERFACE_QS_getAlg(pKey->pQsCtx, &qsAlgId);
    if (OK != status)
        goto exit;

    status = CRYPTO_getAlgoOIDAlloc(pKey->clAlg, qsAlgId, &pOid, &oidLen);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_getPrivateKeyAlloc(pKey->pQsCtx, &pSeed, &seedLen);
    if (OK != status)
        goto exit;

    status = ERR_INVALID_INPUT;
    if (32 != seedLen)
        goto exit;

    if (pKey->clAlg == cid_EC_Ed25519 || pKey->clAlg == cid_EC_Ed448)
    {
        MEccKeyTemplate edTemplate = {0};

        status = CRYPTO_INTERFACE_EC_getKeyParametersAllocAux(
            MOC_ECC(hwAccelCtx) pKey->key.pECC, &edTemplate, MOC_GET_PRIVATE_KEY_DATA);
        if (OK == status)
        {
            tradKeyLen = edTemplate.privateKeyLen;
            status = DIGI_MALLOC_MEMCPY((void **) &pTradKey, tradKeyLen,
                                       edTemplate.pPrivateKey, tradKeyLen);
        }
        (void) CRYPTO_INTERFACE_EC_freeKeyTemplateAux(pKey->key.pECC, &edTemplate);
        if (OK != status)
            goto exit;
    }
    else if (pKey->clAlg < cid_RSA_2048_PKCS15)
    {
        static const ubyte kEcVersion = 1;

        status = CRYPTO_INTERFACE_EC_getKeyParametersAllocAux(
            MOC_ECC(hwAccelCtx) pKey->key.pECC, &keyTemplate, MOC_GET_PRIVATE_KEY_DATA);
        if (OK != status)
            goto exit;

        status = EC_getCurveIdFromKey(pKey->key.pECC, &curveId);
        if (OK != status)
            goto exit;

        status = GetCurveOid(curveId, curveOid, sizeof(curveOid), &curveOidLen);
        if (OK != status)
            goto exit;
        if (curveOidLen <= 2 || curveOidLen > sizeof(curveOid))
        {
            status = ERR_INVALID_INPUT;
            goto exit;
        }

        status = MAsn1CreateElementArray(ecTemplate, 4, MASN1_FNCT_ENCODE, NULL, &pEcArray);
        if (OK != status)
            goto exit;

        pEcArray[1].value.pValue = (ubyte *)&kEcVersion;
        pEcArray[1].valueLen = 1;
        pEcArray[1].state = MASN1_STATE_SET_COMPLETE;
        pEcArray[2].value.pValue = keyTemplate.pPrivateKey;
        pEcArray[2].valueLen = keyTemplate.privateKeyLen;
        pEcArray[2].state = MASN1_STATE_SET_COMPLETE;
        pEcArray[3].value.pValue = curveOid + 2;
        pEcArray[3].valueLen = curveOidLen - 2;
        pEcArray[3].state = MASN1_STATE_SET_COMPLETE;

        status = MAsn1Encode(pEcArray, NULL, 0, &tradKeyLen);
        if (OK == status)
            status = ERR_INVALID_INPUT;
        if (ERR_BUFFER_TOO_SMALL != status)
            goto exit;

        status = DIGI_MALLOC((void **) &pTradKey, tradKeyLen);
        if (OK != status)
            goto exit;

        status = MAsn1Encode(pEcArray, pTradKey, tradKeyLen, &tradKeyLen);
        if (OK != status)
            goto exit;
    }
    else
    {
        status = SerializeRsaKeyAlloc(MOC_ASYM(hwAccelCtx) pKey, privateKeyInfoDer,
                                      &pRsaKeyInfo, &rsaKeyInfoLen);
        if (OK != status)
            goto exit;

        status = CRYPTO_findKeyInfoComponents(
            pRsaKeyInfo, rsaKeyInfoLen, &pAlgId, &algIdLen,
            &pKeyData, &keyDataLen, &isPrivate);
        if (OK != status)
            goto exit;

        status = ERR_INVALID_INPUT;
        if (!isPrivate || 0 == keyDataLen)
            goto exit;

        status = DIGI_MALLOC_MEMCPY((void **) &pTradKey, keyDataLen, pKeyData, keyDataLen);
        if (OK != status)
            goto exit;
        tradKeyLen = keyDataLen;
    }

    status = ERR_INVALID_INPUT;
    if (0 == tradKeyLen || seedLen > 0xFFFFFFFFu - tradKeyLen)
        goto exit;
    compositeKeyLen = seedLen + tradKeyLen;

    status = DIGI_MALLOC((void **) &pCompositeKey, compositeKeyLen);
    if (OK != status)
        goto exit;

    status = DIGI_MEMCPY(pCompositeKey, pSeed, seedLen);
    if (OK != status)
        goto exit;
    status = DIGI_MEMCPY(pCompositeKey + seedLen, pTradKey, tradKeyLen);
    if (OK != status)
        goto exit;

    status = MAsn1CreateElementArray(pTemplate, 5, MASN1_FNCT_ENCODE, NULL, &pArray);
    if (OK != status)
        goto exit;

    pArray[1].value.pValue = &version;
    pArray[1].valueLen = 1;
    pArray[1].state = MASN1_STATE_SET_COMPLETE;
    pArray[3].value.pValue = pOid;
    pArray[3].valueLen = oidLen;
    pArray[3].state = MASN1_STATE_SET_COMPLETE;
    pArray[4].value.pValue = pCompositeKey;
    pArray[4].valueLen = compositeKeyLen;
    pArray[4].state = MASN1_STATE_SET_COMPLETE;

    status = MAsn1Encode(pArray, NULL, 0, &derLen);
    if (OK == status)
        status = ERR_INVALID_INPUT;
    if (ERR_BUFFER_TOO_SMALL != status)
        goto exit;

    status = DIGI_MALLOC((void **) &pDer, derLen);
    if (OK != status)
        goto exit;
    status = MAsn1Encode(pArray, pDer, derLen, &derLen);
    if (OK != status)
        goto exit;

    *ppEncoding = pDer;
    pDer = NULL;
    *pEncodingLen = derLen;

exit:
    if (NULL != pEcArray)
    {
        pEcArray[1].value.pValue = NULL;
        pEcArray[2].value.pValue = NULL;
        pEcArray[3].value.pValue = NULL;
        (void) MAsn1FreeElementArray(&pEcArray);
    }
    if (NULL != pArray)
    {
        pArray[1].value.pValue = NULL;
        pArray[3].value.pValue = NULL;
        pArray[4].value.pValue = NULL;
        (void) MAsn1FreeElementArray(&pArray);
    }
    if (NULL != pSeed)
        (void) DIGI_MEMSET_FREE(&pSeed, seedLen);
    if (NULL != pTradKey)
        (void) DIGI_MEMSET_FREE(&pTradKey, tradKeyLen);
    if (NULL != pTradPub)
        (void) DIGI_FREE((void **) &pTradPub);
    if (NULL != pRsaKeyInfo)
        (void) DIGI_MEMSET_FREE(&pRsaKeyInfo, rsaKeyInfoLen);
    if (NULL != pCompositeKey)
        (void) DIGI_MEMSET_FREE(&pCompositeKey, compositeKeyLen);
    if (NULL != pOid)
        (void) DIGI_MEMSET_FREE(&pOid, oidLen);
    if (NULL != pDer)
        (void) DIGI_MEMSET_FREE(&pDer, derLen);
    if (NULL != keyTemplate.pPrivateKey || NULL != keyTemplate.pPublicKey)
        (void) EC_freeKeyTemplate(pKey->key.pECC, &keyTemplate);

    return status;
}

static MSTATUS DerEncodeHybridPublicKeyAlloc(MOC_ASYM(hwAccelDescr hwAccelCtx) AsymmetricKey *pKey, ubyte **ppEncoding, ubyte4 *pEncodingLen)
{
    return ERR_NOT_IMPLEMENTED;
}

static MSTATUS DeserializeHybridKey(MOC_ASYM(hwAccelDescr hwAccelCtx) ubyte *pSerializedKey, ubyte4 serializedKeyLen, AsymmetricKey *pAsymKey)
{
    MSTATUS status = ERR_NULL_POINTER;
    MAsn1Element *pArray = NULL;
    ubyte4 bytesRead = 0;
    ubyte *pOid = NULL;
    ubyte4 oidLen = 0;
    ubyte *pCompositeKey = NULL;
    ubyte4 compositeKeyLen = 0;
    ubyte *pTradPriv = NULL;
    ubyte4 tradPrivLen = 0;
    ubyte *pEccPriv = NULL;
    ubyte4 eccPrivLen = 0;
    ubyte *pEccPub = NULL;
    ubyte4 eccPubLen = 0;
    ubyte4 eccCurveId = 0;
    ubyte4 clAlgId = 0;
    ubyte4 qsAlgId = 0;
    ubyte expectedVersion = 0;
    QS_CTX *pQsCtx = NULL;
    ECCKey *pEccKey = NULL;
    MAlgoId *pAlgoId = NULL;

    MAsn1TypeAndCount pTemplate[6] =
    {
        { MASN1_TYPE_SEQUENCE, 4 },
        { MASN1_TYPE_INTEGER, 0 },
        { MASN1_TYPE_SEQUENCE, 1 },
        { MASN1_TYPE_OID, 0 },
        { MASN1_TYPE_OCTET_STRING, 0 },
        { MASN1_TYPE_BIT_STRING | MASN1_OPTIONAL | MASN1_IMPLICIT | 1, 0 }
    };

    if (NULL == pSerializedKey || NULL == pAsymKey)
        goto exit;

    status = MAsn1CreateElementArray(pTemplate, 6, MASN1_FNCT_DECODE, NULL, &pArray);
    if (OK != status)
        goto exit;

    status = MAsn1Decode(pSerializedKey, serializedKeyLen, pArray, &bytesRead);
    if (OK != status)
        goto exit;

    status = ERR_INVALID_INPUT;
    if (bytesRead != serializedKeyLen || 1 != pArray[1].valueLen)
        goto exit;
    if (NULL != pArray[5].value.pValue)
    {
        expectedVersion = 1;
        if (pArray[5].valueLen < 2 || 0 != pArray[5].value.pValue[0])
            goto exit;
    }
    if (expectedVersion != pArray[1].value.pValue[0])
        goto exit;

    pOid = pArray[3].encoding.pEncoding;
    oidLen = pArray[3].encodingLen;
    if (NULL == pOid || oidLen < 3 || 0x06 != pOid[0])
    {
        status = ERR_INVALID_INPUT;
        goto exit;
    }

    status = CRYPTO_getHybridCurveAlgoFromOID(pOid + 2, oidLen - 2, &clAlgId, &qsAlgId);
    if (OK != status)
        goto exit;

    pCompositeKey = pArray[4].value.pValue;
    compositeKeyLen = pArray[4].valueLen;
    status = ERR_INVALID_INPUT;
    if (NULL == pCompositeKey || compositeKeyLen <= 32)
        goto exit;

    pTradPriv = pCompositeKey + 32;
    tradPrivLen = compositeKeyLen - 32;

    status = CRYPTO_INTERFACE_QS_newCtx(MOC_HASH(hwAccelCtx) &pQsCtx, qsAlgId);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_setPrivateKey(pQsCtx, pCompositeKey, 32);
    if (OK != status)
        goto exit;

    if (clAlgId == cid_EC_Ed25519 || clAlgId == cid_EC_Ed448)
    {
        status = CRYPTO_INTERFACE_EC_newKeyAux(clAlgId, &pEccKey);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_EC_setKeyParametersAux(
            MOC_ECC(hwAccelCtx) pEccKey, NULL, 0, pTradPriv, tradPrivLen);
        if (OK != status)
            goto exit;

        pAsymKey->key.pECC = pEccKey;
        pEccKey = NULL;
    }
    else if (clAlgId < cid_RSA_2048_PKCS15)
    {
        status = DeserializeEccKeyPKCS8X509(
            NULL, pTradPriv, tradPrivLen, &eccCurveId,
            &pEccPriv, &eccPrivLen, &pEccPub, &eccPubLen, &pAlgoId);
        if (OK != status)
            goto exit;

        status = ERR_INVALID_INPUT;
        if (clAlgId != eccCurveId || NULL == pEccPriv || 0 == eccPrivLen)
            goto exit;

        status = CRYPTO_INTERFACE_EC_newKeyAux(clAlgId, &pEccKey);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_EC_setKeyParametersAux(
            MOC_ECC(hwAccelCtx) pEccKey, NULL, 0, pEccPriv, eccPrivLen);
        if (OK != status)
            goto exit;

        pAsymKey->key.pECC = pEccKey;
        pEccKey = NULL;
    }
    else
    {
        status = DeserializeRsaKey(MOC_ASYM(hwAccelCtx) pTradPriv, tradPrivLen, pAsymKey, NULL);
        if (OK != status)
            goto exit;
    }

    pAsymKey->type = akt_hybrid;
    pAsymKey->pQsCtx = pQsCtx;
    pQsCtx = NULL;
    pAsymKey->clAlg = clAlgId;

exit:
    if (NULL != pEccKey)
        (void) CRYPTO_INTERFACE_EC_deleteKeyAux(&pEccKey);
    if (NULL != pQsCtx)
        (void) CRYPTO_INTERFACE_QS_deleteCtx(&pQsCtx);
    if (NULL != pArray)
        (void) MAsn1FreeElementArray(&pArray);
    if (NULL != pAlgoId)
        (void) ALG_ID_free(&pAlgoId);

    return status;
}

static MSTATUS SerializeHybridKeyAlloc(MOC_ASYM(hwAccelDescr hwAccelCtx) AsymmetricKey *pAsymKey, serializedKeyFormat keyFormat, ubyte **ppSerializedKey, ubyte4 *pSerializedKeyLen)
{
    MSTATUS status = ERR_NULL_POINTER;
    
    if (NULL == pAsymKey)  /* other params will be checked for NULL in below calls */
        goto exit;
    
    /* caller already checked type to be akt_hybrid */

    /* If requesting a blob, get a blob.
     */
    if (mocanaBlobVersion2 == keyFormat)
    {
        status = KEYBLOB_makeHybridBlob(MOC_ASYM(hwAccelCtx) pAsymKey, ppSerializedKey, pSerializedKeyLen);
        goto exit;
    }
    
    /* At this point, the format should be either pub key or pri key DER. We don't
     * build PEM directly, the contents of PEM is the DER and the caller should
     * take care of the PEM with any DER.
     * Build the DER of the key data.
     * But first, make sure the format matches.
     * Use the QS context to determine if it's private.
     */

    status = ERR_INVALID_INPUT;
    if (privateKeyInfoDer == keyFormat || privateKeyPem == keyFormat)
    {
        if (!pAsymKey->pQsCtx->isPrivate)
            goto exit;

        status = DerEncodeHybridPrivateKeyAlloc(MOC_ASYM(hwAccelCtx) pAsymKey, ppSerializedKey, pSerializedKeyLen);
    }
    else if (publicKeyInfoDer == keyFormat || publicKeyPem == keyFormat)
    {
        status = DerEncodeHybridPublicKeyAlloc(MOC_ASYM(hwAccelCtx) pAsymKey, ppSerializedKey, pSerializedKeyLen);
    }

exit:
    
    return status;
}

extern MSTATUS KeySerializeHybrid (
    MOC_ASYM(hwAccelDescr hwAccelCtx)
    AsymmetricKey *pAsymKey,
    serializedKeyFormat keyFormat,
    ubyte **ppSerializedKey,
    ubyte4 *pSerializedKeyLen
    )
{
    MSTATUS status = ERR_NULL_POINTER;
    ubyte4 keyType = 0, version = 0;
    
    if ( NULL == pAsymKey || NULL == ppSerializedKey || NULL == pSerializedKeyLen )
        goto exit;
    
    if (deserialize == keyFormat)
    {
        if ( NULL == *ppSerializedKey || 0 == *pSerializedKeyLen )
            goto exit;
        
        if (0x00 == (*ppSerializedKey)[0])
        {
            status = KEYBLOB_parseHeader(*ppSerializedKey, *pSerializedKeyLen, &keyType, &version);
            if (OK != status)
                goto exit;
            
            status = ERR_BAD_KEY_BLOB;
            if (akt_hybrid != keyType)
            {
                goto exit;
            }
            
            status = KEYBLOB_extractKeyBlobEx(*ppSerializedKey, *pSerializedKeyLen, pAsymKey);
        }
        else
        {
            /* RFC 10073 private keys use the ML-DSA seed followed by the traditional private-key encoding. */
            status = DeserializeHybridKey(MOC_ASYM(hwAccelCtx) *ppSerializedKey, *pSerializedKeyLen, pAsymKey);
        }
    }
    else /* serialize */
    {
        /* Before serializing, make sure the type is hybrid. */
        status = ERR_BAD_KEY;
        if (akt_hybrid != pAsymKey->type)
            goto exit;
        
        status = SerializeHybridKeyAlloc(MOC_ASYM(hwAccelCtx) pAsymKey, keyFormat, ppSerializedKey, pSerializedKeyLen);
    }
    
exit:
    
    return status;
}
#endif /* defined(__ENABLE_DIGICERT_ECC__) && defined(__ENABLE_DIGICERT_PQC__) */
