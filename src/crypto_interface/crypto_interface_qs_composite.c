/*
 * crypto_interface_qs_composite.c
 *
 * @brief Composite signature APIs for quantum safe and classical crypto.
 * @details Composite signature APIs for quantum safe and classical crypto.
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

#if defined(__ENABLE_DIGICERT_PQC__) && defined(__ENABLE_DIGICERT_PQC_SIG__) && defined(__ENABLE_DIGICERT_PQC_SIG_STREAMING__)

#include "../common/mtypes.h"
#include "../common/mocana.h"
#include "../crypto/hw_accel.h"
#include "../common/mdefs.h"
#include "../common/merrors.h"
#include "../common/mrtos.h"
#include "../common/mstdlib.h"
#include "../common/vlong.h"
#include "../common/random.h"
#include "../common/prime.h"
#include "../crypto/pubcrypto.h"
#include "../crypto/rsa.h"
#include "../crypto/ecc.h"
#include "../crypto/ca_mgmt.h"
#include "../crypto/sha256.h"
#include "../crypto/sha512.h"
#include "../crypto/sha3.h"

#include "../crypto_interface/crypto_interface_qs.h"
#include "../crypto_interface/crypto_interface_qs_sig.h"
#include "../crypto_interface/crypto_interface_qs_composite.h"
#include "../crypto_interface/cryptointerface.h"
#include "../crypto_interface/crypto_interface_priv.h"
#include "../crypto_interface/crypto_interface_sha256.h"
#include "../crypto_interface/crypto_interface_sha512.h"
#include "../crypto_interface/crypto_interface_sha3.h"

/* The prefix "CompositeAlgorithmSignatures2025" */
static const ubyte gpPrefix[32] =
{
    0x43, 0x6F, 0x6D, 0x70, 0x6F, 0x73, 0x69, 0x74, 0x65, 0x41, 0x6C, 0x67, 0x6F, 0x72, 0x69, 0x74, 
    0x68, 0x6D, 0x53, 0x69, 0x67, 0x6E, 0x61, 0x74, 0x75, 0x72, 0x65, 0x73, 0x32, 0x30, 0x32, 0x35,
};
#define QS_COMPOSITE_PREFIX_LEN 32
#define QS_COMPOSITE_MAX_CONTEXT_LEN 255

typedef struct
{
    const ubyte *pLabel;
    ubyte4 labelLen;
    ubyte tradHashAlgo;
    ubyte preHashAlgo;
    ubyte4 preHashLen;
    byteBoolean isEcdsa;
} qsCompositeParams;

#define QS_COMPOSITE_SET_LABEL(label) \
    do { pParams->pLabel = (const ubyte *) (label); pParams->labelLen = (ubyte4) (sizeof(label) - 1); } while (0)

static MSTATUS CRYPTO_INTERFACE_QS_compositeGetParams(
    AsymmetricKey *pKey,
    qsCompositeParams *pParams)
{
    MSTATUS status;
    ubyte4 qsAlg;

    if (NULL == pKey || NULL == pParams)
        return ERR_NULL_POINTER;

    if (akt_hybrid != pKey->type)
        return ERR_INVALID_ARG;

    status = CRYPTO_INTERFACE_QS_getAlg(pKey->pQsCtx, &qsAlg);
    if (OK != status)
        return status;

    pParams->isEcdsa = FALSE;
    pParams->preHashLen = SHA512_RESULT_SIZE;

    switch (qsAlg)
    {
        case cid_PQC_MLDSA_44:
            pParams->preHashAlgo = ht_sha256;
            pParams->preHashLen = SHA256_RESULT_SIZE;
            switch (pKey->clAlg)
            {
                case cid_RSA_2048_PSS:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA44-RSA2048-PSS-SHA256");
                    pParams->tradHashAlgo = ht_sha256;
                    break;
                case cid_RSA_2048_PKCS15:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256");
                    pParams->tradHashAlgo = ht_sha256;
                    break;
                case cid_EC_P256:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA44-ECDSA-P256-SHA256");
                    pParams->tradHashAlgo = ht_sha256;
                    pParams->isEcdsa = TRUE;
                    break;
                case cid_EC_Ed25519:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA44-Ed25519-SHA512");
                    pParams->preHashAlgo = ht_sha512;
                    pParams->preHashLen = SHA512_RESULT_SIZE;
                    pParams->tradHashAlgo = ht_sha512;
                    break;
                default:
                    return ERR_INVALID_ARG;
            }
            break;

        case cid_PQC_MLDSA_65:
            pParams->preHashAlgo = ht_sha512;
            switch (pKey->clAlg)
            {
                case cid_RSA_3072_PSS:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA65-RSA3072-PSS-SHA512");
                    pParams->tradHashAlgo = ht_sha256;
                    break;
                case cid_RSA_3072_PKCS15:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512");
                    pParams->tradHashAlgo = ht_sha256;
                    break;
                case cid_RSA_4096_PSS:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA65-RSA4096-PSS-SHA512");
                    pParams->tradHashAlgo = ht_sha384;
                    break;
                case cid_RSA_4096_PKCS15:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512");
                    pParams->tradHashAlgo = ht_sha384;
                    break;
                case cid_EC_P256:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA65-ECDSA-P256-SHA512");
                    pParams->tradHashAlgo = ht_sha256;
                    pParams->isEcdsa = TRUE;
                    break;
                case cid_EC_P384:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA65-ECDSA-P384-SHA512");
                    pParams->tradHashAlgo = ht_sha384;
                    pParams->isEcdsa = TRUE;
                    break;
                case cid_EC_Ed25519:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA65-Ed25519-SHA512");
                    pParams->tradHashAlgo = ht_sha512;
                    break;
                default:
                    return ERR_INVALID_ARG;
            }
            break;

        case cid_PQC_MLDSA_87:
            pParams->preHashAlgo = ht_sha512;
            switch (pKey->clAlg)
            {
                case cid_RSA_3072_PSS:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA87-RSA3072-PSS-SHA512");
                    pParams->tradHashAlgo = ht_sha256;
                    break;
                case cid_RSA_4096_PSS:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA87-RSA4096-PSS-SHA512");
                    pParams->tradHashAlgo = ht_sha384;
                    break;
                case cid_EC_P384:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA87-ECDSA-P384-SHA512");
                    pParams->tradHashAlgo = ht_sha384;
                    pParams->isEcdsa = TRUE;
                    break;
                case cid_EC_P521:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA87-ECDSA-P521-SHA512");
                    pParams->tradHashAlgo = ht_sha512;
                    pParams->isEcdsa = TRUE;
                    break;
                case cid_EC_Ed448:
                    QS_COMPOSITE_SET_LABEL("COMPSIG-MLDSA87-Ed448-SHAKE256");
                    pParams->preHashAlgo = ht_shake256;
                    pParams->preHashLen = SHAKE256_RESULT_SIZE;
                    pParams->tradHashAlgo = ht_sha512;
                    break;
                default:
                    return ERR_INVALID_ARG;
            }
            break;

        default:
            return ERR_INVALID_ARG;
    }

    return OK;
}

static MSTATUS CRYPTO_INTERFACE_QS_compositeBuildMprime(
    const qsCompositeParams *pParams,
    const ubyte *pContext,
    ubyte4 contextLen,
    const ubyte *pPreHashedMessage,
    ubyte4 preHashedMessageLen,
    ubyte **ppMprime,
    ubyte4 *pMprimeLen)
{
    MSTATUS status;
    ubyte *pPtr;

    if (NULL == pParams || NULL == ppMprime || NULL == pMprimeLen)
        return ERR_NULL_POINTER;
    if (contextLen > QS_COMPOSITE_MAX_CONTEXT_LEN)
        return ERR_INVALID_ARG;
    if ((NULL == pContext && contextLen) ||
        (NULL == pPreHashedMessage && preHashedMessageLen))
        return ERR_NULL_POINTER;

    *ppMprime = NULL;
    *pMprimeLen = QS_COMPOSITE_PREFIX_LEN + pParams->labelLen + 1 +
                  contextLen + preHashedMessageLen;
    status = DIGI_MALLOC((void **) ppMprime, *pMprimeLen);
    if (OK != status)
        return status;

    pPtr = *ppMprime;
    (void) DIGI_MEMCPY(pPtr, gpPrefix, QS_COMPOSITE_PREFIX_LEN);
    pPtr += QS_COMPOSITE_PREFIX_LEN;
    (void) DIGI_MEMCPY(pPtr, pParams->pLabel, pParams->labelLen);
    pPtr += pParams->labelLen;
    *pPtr++ = (ubyte) contextLen;
    if (contextLen)
    {
        (void) DIGI_MEMCPY(pPtr, pContext, contextLen);
        pPtr += contextLen;
    }
    if (preHashedMessageLen)
        (void) DIGI_MEMCPY(pPtr, pPreHashedMessage, preHashedMessageLen);

    return OK;
}

static ubyte4 CRYPTO_INTERFACE_QS_compositeDerLengthSize(ubyte4 len)
{
    return (len < 128) ? 1 : 2;
}

static void CRYPTO_INTERFACE_QS_compositeWriteDerLength(ubyte *pOutput, ubyte4 len)
{
    if (len < 128)
    {
        pOutput[0] = (ubyte) len;
    }
    else
    {
        pOutput[0] = 0x81;
        pOutput[1] = (ubyte) len;
    }
}

static MSTATUS CRYPTO_INTERFACE_QS_compositeEncodeEcdsaSignature(
    const ubyte *pRawSignature,
    ubyte4 rawSignatureLen,
    ubyte4 elementLen,
    ubyte *pSignature,
    ubyte4 bufferSize,
    ubyte4 *pSignatureLen)
{
    ubyte4 rLen;
    ubyte4 sLen;
    ubyte4 rEncodedLen;
    ubyte4 sEncodedLen;
    ubyte4 sequenceLen;
    ubyte4 sequenceLenSize;
    ubyte4 outputLen;
    ubyte *pPtr;
    const ubyte *pR;
    const ubyte *pS;

    if (NULL == pRawSignature || NULL == pSignature || NULL == pSignatureLen)
        return ERR_NULL_POINTER;
    if (rawSignatureLen != 2 * elementLen)
        return ERR_INVALID_INPUT;

    pR = pRawSignature;
    pS = pRawSignature + elementLen;
    rLen = elementLen;
    sLen = elementLen;
    while (rLen > 1 && 0 == *pR)
    {
        pR++;
        rLen--;
    }
    while (sLen > 1 && 0 == *pS)
    {
        pS++;
        sLen--;
    }

    rEncodedLen = rLen + ((*pR & 0x80) ? 1 : 0);
    sEncodedLen = sLen + ((*pS & 0x80) ? 1 : 0);
    sequenceLen = 2 + rEncodedLen + 2 + sEncodedLen;
    sequenceLenSize = CRYPTO_INTERFACE_QS_compositeDerLengthSize(sequenceLen);
    outputLen = 1 + sequenceLenSize + sequenceLen;
    *pSignatureLen = outputLen;
    if (bufferSize < outputLen)
        return ERR_BUFFER_TOO_SMALL;

    pPtr = pSignature;
    *pPtr++ = 0x30;
    CRYPTO_INTERFACE_QS_compositeWriteDerLength(pPtr, sequenceLen);
    pPtr += sequenceLenSize;

    *pPtr++ = 0x02;
    *pPtr++ = (ubyte) rEncodedLen;
    if (rEncodedLen != rLen)
        *pPtr++ = 0;
    (void) DIGI_MEMCPY(pPtr, pR, rLen);
    pPtr += rLen;

    *pPtr++ = 0x02;
    *pPtr++ = (ubyte) sEncodedLen;
    if (sEncodedLen != sLen)
        *pPtr++ = 0;
    (void) DIGI_MEMCPY(pPtr, pS, sLen);

    return OK;
}

static MSTATUS CRYPTO_INTERFACE_QS_compositeReadDerLength(
    const ubyte *pInput,
    ubyte4 inputLen,
    ubyte4 *pLength,
    ubyte4 *pLengthBytes)
{
    if (NULL == pInput || NULL == pLength || NULL == pLengthBytes || 0 == inputLen)
        return ERR_INVALID_INPUT;

    if (pInput[0] < 0x80)
    {
        *pLength = pInput[0];
        *pLengthBytes = 1;
        return OK;
    }

    if (0x81 != pInput[0] || inputLen < 2 || pInput[1] < 0x80)
        return ERR_INVALID_INPUT;

    *pLength = pInput[1];
    *pLengthBytes = 2;
    return OK;
}

static MSTATUS CRYPTO_INTERFACE_QS_compositeDecodeEcdsaSignature(
    const ubyte *pSignature,
    ubyte4 signatureLen,
    ubyte4 elementLen,
    ubyte *pRawSignature)
{
    MSTATUS status;
    ubyte4 sequenceLen;
    ubyte4 sequenceLenBytes;
    ubyte4 offset;
    ubyte4 integerLen;
    ubyte4 integerLenBytes;
    ubyte4 valueLen;
    ubyte4 i;

    if (NULL == pSignature || NULL == pRawSignature || 0 == signatureLen)
        return ERR_NULL_POINTER;
    if (0x30 != pSignature[0])
        return ERR_INVALID_INPUT;

    status = CRYPTO_INTERFACE_QS_compositeReadDerLength(
        pSignature + 1, signatureLen - 1, &sequenceLen, &sequenceLenBytes);
    if (OK != status || sequenceLen != signatureLen - 1 - sequenceLenBytes)
        return ERR_INVALID_INPUT;

    offset = 1 + sequenceLenBytes;
    for (i = 0; i < 2; i++)
    {
        ubyte *pValue = pRawSignature + (i * elementLen);
        if (offset >= signatureLen || 0x02 != pSignature[offset])
            return ERR_INVALID_INPUT;
        offset++;

        status = CRYPTO_INTERFACE_QS_compositeReadDerLength(
            pSignature + offset, signatureLen - offset, &integerLen, &integerLenBytes);
        if (OK != status)
            return ERR_INVALID_INPUT;
        offset += integerLenBytes;
        if (0 == integerLen || integerLen > signatureLen - offset)
            return ERR_INVALID_INPUT;

        valueLen = integerLen;
        if (0 != (pSignature[offset] & 0x80))
            return ERR_INVALID_INPUT;
        if (integerLen > 1 && 0 == pSignature[offset] &&
            0 == (pSignature[offset + 1] & 0x80))
            return ERR_INVALID_INPUT;
        if (0 == pSignature[offset])
        {
            offset++;
            valueLen--;
        }
        if (valueLen > elementLen)
            return ERR_INVALID_INPUT;

        (void) DIGI_MEMSET(pValue, 0, elementLen - valueLen);
        (void) DIGI_MEMCPY(pValue + elementLen - valueLen, pSignature + offset, valueLen);
        offset += valueLen;
    }

    return (offset == signatureLen) ? OK : ERR_INVALID_INPUT;
}

/*---------------------------------------------------------------------------*/

MOC_EXTERN MSTATUS CRYPTO_INTERFACE_QS_compositeGetSigLen(
    MOC_ASYM(hwAccelDescr hwAccelCtx)
    AsymmetricKey *pKey,
    ubyte4 *pSignatureLen
)
{
    MSTATUS status;
    ubyte4 qsSigLen = 0;
    ubyte4 tradSigLen = 0;
    ubyte4 elementLen = 0;
    qsCompositeParams params;

    if (NULL == pKey || NULL == pSignatureLen)
        return ERR_NULL_POINTER;

    status = CRYPTO_INTERFACE_QS_compositeGetParams(pKey, &params);
    if (OK != status)
        return status;

    status = CRYPTO_INTERFACE_QS_SIG_getSignatureLen(pKey->pQsCtx, &qsSigLen);
    if (OK != status)
        return status;

    if (params.isEcdsa)
    {
        status = CRYPTO_INTERFACE_EC_getElementByteStringLenAux(pKey->key.pECC, &elementLen);
        if (OK != status)
            return status;
        tradSigLen = (2 * elementLen) + 7 +
                     CRYPTO_INTERFACE_QS_compositeDerLengthSize((2 * elementLen) + 6);
    }
    else if (pKey->clAlg < cid_RSA_2048_PKCS15)
    {
        status = CRYPTO_INTERFACE_EC_getElementByteStringLenAux(pKey->key.pECC, &tradSigLen);
        if (OK != status)
            return status;
        tradSigLen *= 2;
    }
    else
    {
        sbyte4 rsaSigLen = 0;
        status = CRYPTO_INTERFACE_RSA_getCipherTextLengthAux(MOC_RSA(hwAccelCtx) pKey->key.pRSA, &rsaSigLen);
        if (OK != status)
            return status;
        tradSigLen = (ubyte4) rsaSigLen;
    }

    *pSignatureLen = qsSigLen + tradSigLen;

    return OK;
}

/*---------------------------------------------------------------------------*/

MOC_EXTERN MSTATUS CRYPTO_INTERFACE_QS_compositePreHashMessage(
    MOC_ASYM(hwAccelDescr hwAccelCtx)
    AsymmetricKey *pKey,
    const ubyte *pMessage,
    ubyte4 messageLen,
    ubyte *pPreHashedMessage,
    ubyte4 bufferSize,
    ubyte4 *pPreHashedMessageLen)
{
    MSTATUS status;
    qsCompositeParams params;

    if (NULL == pPreHashedMessageLen || (NULL == pMessage && messageLen))
        return ERR_NULL_POINTER;

    status = CRYPTO_INTERFACE_QS_compositeGetParams(pKey, &params);
    if (OK != status)
        return status;

    *pPreHashedMessageLen = params.preHashLen;
    if (NULL == pPreHashedMessage || bufferSize < params.preHashLen)
        return ERR_BUFFER_TOO_SMALL;

    switch (params.preHashAlgo)
    {
        case ht_sha256:
            return CRYPTO_INTERFACE_SHA256_completeDigest(MOC_HASH(hwAccelCtx) pMessage, messageLen, pPreHashedMessage);
        case ht_sha512:
            return CRYPTO_INTERFACE_SHA512_completeDigest(MOC_HASH(hwAccelCtx) pMessage, messageLen, pPreHashedMessage);
        case ht_shake256:
            return CRYPTO_INTERFACE_SHA3_completeDigest(MOC_HASH(hwAccelCtx) MOCANA_SHA3_MODE_SHAKE256,
                                                        (ubyte *) pMessage, messageLen, pPreHashedMessage,
                                                        params.preHashLen);
        default:
            return ERR_INVALID_ARG;
    }
}

MOC_EXTERN MSTATUS CRYPTO_INTERFACE_QS_compositeGetPreHashAlgorithm(
    AsymmetricKey *pKey,
    ubyte4 *pHashAlgo)
{
    MSTATUS status;
    qsCompositeParams params;

    if (NULL == pHashAlgo)
        return ERR_NULL_POINTER;

    status = CRYPTO_INTERFACE_QS_compositeGetParams(pKey, &params);
    if (OK != status)
        return status;

    *pHashAlgo = params.preHashAlgo;
    return OK;
}

/*---------------------------------------------------------------------------*/

MOC_EXTERN MSTATUS CRYPTO_INTERFACE_QS_compositeSign(
    MOC_ASYM(hwAccelDescr hwAccelCtx)
    AsymmetricKey *pKey,
    RNGFun rngFun,
    void* rngArg,
    const ubyte *pContext,
    ubyte4 contextLen,
    const ubyte *pPreHashedMessage,
    ubyte4 preHashedMessageLen,
    ubyte *pSignature,
    ubyte4 bufferSize,
    ubyte4 *pSignatureLen
)
{
    MSTATUS status, qsStatus, tradStatus;
    ubyte4 sigLen = 0;
    ubyte4 qsSigLen = 0;
    ubyte4 tradSigLen = 0;
    ubyte4 elementLen = 0;
    ubyte *pMprime = NULL;
    ubyte4 mPrimeLen = 0;
    ubyte *pRawSig = NULL;
    ubyte4 rawSigLen = 0;
    ubyte4 actualTradSigLen = 0;
    ubyte4 actualSigLen = 0;
    qsCompositeParams params;

    if (NULL == pSignatureLen || NULL == pKey ||
        (NULL == pPreHashedMessage && preHashedMessageLen))
        return ERR_NULL_POINTER;
    if (contextLen > QS_COMPOSITE_MAX_CONTEXT_LEN)
        return ERR_INVALID_ARG;
    if (NULL == pContext && contextLen)
        return ERR_NULL_POINTER;

    status = CRYPTO_INTERFACE_QS_compositeGetParams(pKey, &params);
    if (OK != status)
        goto exit;

    if (preHashedMessageLen != params.preHashLen)
    {
        status = ERR_INVALID_ARG;
        goto exit;
    }

    status = CRYPTO_INTERFACE_QS_compositeGetSigLen(MOC_ASYM(hwAccelCtx) pKey, &sigLen);
    if (OK != status)
        goto exit;

    if (NULL == pSignature || bufferSize < sigLen)
    {
        status = ERR_BUFFER_TOO_SMALL;
        *pSignatureLen = sigLen;
        goto exit;
    }

    status = CRYPTO_INTERFACE_QS_SIG_getSignatureLen(pKey->pQsCtx, &qsSigLen);
    if (OK != status)
        goto exit;
    tradSigLen = sigLen - qsSigLen;

    status = CRYPTO_INTERFACE_QS_compositeBuildMprime(
        &params, pContext, contextLen, pPreHashedMessage,
        preHashedMessageLen, &pMprime, &mPrimeLen);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_SIG_streamingInit(
        pKey->pQsCtx, TRUE, 0, (ubyte *) params.pLabel, params.labelLen);
    if (OK == status)
        status = CRYPTO_INTERFACE_QS_SIG_streamingUpdate(pKey->pQsCtx, pMprime, mPrimeLen);
    if (OK == status)
        status = CRYPTO_INTERFACE_QS_SIG_streamingSignFinal(
            pKey->pQsCtx, rngFun, rngArg, pSignature, qsSigLen, &actualSigLen);
    qsStatus = status;

    if (params.isEcdsa)
    {
        status = CRYPTO_INTERFACE_EC_getElementByteStringLenAux(pKey->key.pECC, &elementLen);
        if (OK != status)
            goto exit;

        rawSigLen = 2 * elementLen;
        status = DIGI_MALLOC((void **) &pRawSig, rawSigLen);
        if (OK != status)
            goto exit;

        tradStatus = CRYPTO_INTERFACE_ECDSA_signMessageExt(
            MOC_ECC(hwAccelCtx) pKey->key.pECC, rngFun, rngArg, params.tradHashAlgo,
            pMprime, mPrimeLen, pRawSig, rawSigLen, &actualTradSigLen, NULL);
        if (OK == tradStatus)
        {
            tradStatus = CRYPTO_INTERFACE_QS_compositeEncodeEcdsaSignature(
                pRawSig, actualTradSigLen, elementLen, pSignature + qsSigLen,
                tradSigLen, &actualTradSigLen);
        }
    }
    else if (pKey->clAlg < cid_RSA_2048_PKCS15)
    {
        tradStatus = CRYPTO_INTERFACE_ECDSA_signMessageExt(
            MOC_ECC(hwAccelCtx) pKey->key.pECC, rngFun, rngArg, params.tradHashAlgo,
            pMprime, mPrimeLen, pSignature + qsSigLen, tradSigLen,
            &actualTradSigLen, NULL);
    }
    else if (cid_RSA_2048_PKCS15 == pKey->clAlg ||
             cid_RSA_3072_PKCS15 == pKey->clAlg ||
             cid_RSA_4096_PKCS15 == pKey->clAlg)
    {
        tradStatus = CRYPTO_INTERFACE_RSA_signData(
            MOC_RSA(hwAccelCtx) pKey->key.pRSA, pMprime, mPrimeLen,
            params.tradHashAlgo, pSignature + qsSigLen, NULL);
        actualTradSigLen = tradSigLen;
    }
    else
    {
        ubyte *pTempSig = NULL;
        ubyte4 tempSigLen = 0;
        ubyte4 saltLen = (ht_sha384 == params.tradHashAlgo) ?
                         SHA384_RESULT_SIZE :
                         ((ht_sha512 == params.tradHashAlgo) ?
                          SHA512_RESULT_SIZE : SHA256_RESULT_SIZE);

        tradStatus = CRYPTO_INTERFACE_PKCS1_rsaPssSign(
            MOC_RSA(hwAccelCtx) (randomContext *) rngArg, pKey->key.pRSA,
            params.tradHashAlgo, MOC_PKCS1_ALG_MGF1, params.tradHashAlgo,
            pMprime, mPrimeLen, saltLen, &pTempSig, &tempSigLen);
        if (OK == tradStatus && tempSigLen == tradSigLen)
        {
            (void) DIGI_MEMCPY(pSignature + qsSigLen, pTempSig, tempSigLen);
            actualTradSigLen = tempSigLen;
        }
        else if (OK == tradStatus)
        {
            tradStatus = ERR_INVALID_INPUT;
        }

        if (NULL != pTempSig)
            (void) DIGI_MEMSET_FREE(&pTempSig, tempSigLen);
    }

    if (OK != qsStatus || OK != status || OK != tradStatus || actualSigLen != qsSigLen)
    {
        (void) DIGI_MEMSET(pSignature, 0x00, sigLen);
        status = ERR_INVALID_INPUT;
        goto exit;
    }

    *pSignatureLen = qsSigLen + actualTradSigLen;
    status = OK;

exit:

    if (NULL != pMprime)
        (void) DIGI_MEMSET_FREE(&pMprime, mPrimeLen);
    if (NULL != pRawSig)
        (void) DIGI_MEMSET_FREE(&pRawSig, rawSigLen);

    return status;
}

/*---------------------------------------------------------------------------*/

MOC_EXTERN MSTATUS CRYPTO_INTERFACE_QS_compositeVerify(
    MOC_ASYM(hwAccelDescr hwAccelCtx)
    AsymmetricKey *pKey,
    const ubyte *pContext,
    ubyte4 contextLen,
    const ubyte *pPreHashedMessage,
    ubyte4 preHashedMessageLen,
    ubyte *pSignature,
    ubyte4 signatureLen,
    ubyte4 *pVerifyStatus
)
{
    MSTATUS status;
    ubyte4 sigLen = 0;
    ubyte4 expQsSigLen = 0;
    ubyte *pMprime = NULL;
    ubyte4 mPrimeLen = 0;
    ubyte4 tradSigLen = 0;
    ubyte4 elementLen = 0;
    ubyte *pRawSig = NULL;
    qsCompositeParams params;
    ubyte4 vStatus = 1;

    if (NULL == pVerifyStatus || NULL == pKey || NULL == pSignature ||
        (NULL == pPreHashedMessage && preHashedMessageLen))
        return ERR_NULL_POINTER;
    if (contextLen > QS_COMPOSITE_MAX_CONTEXT_LEN)
        return ERR_INVALID_ARG;
    if (NULL == pContext && contextLen)
        return ERR_NULL_POINTER;

    *pVerifyStatus = 1;

    status = CRYPTO_INTERFACE_QS_compositeGetParams(pKey, &params);
    if (OK != status)
        goto exit;

    if (preHashedMessageLen != params.preHashLen)
    {
        status = ERR_INVALID_ARG;
        goto exit;
    }

    status = CRYPTO_INTERFACE_QS_compositeGetSigLen(MOC_ASYM(hwAccelCtx) pKey, &sigLen);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_SIG_getSignatureLen(pKey->pQsCtx, &expQsSigLen);
    if (OK != status)
        goto exit;

    if (signatureLen < expQsSigLen)
        goto exit;

    tradSigLen = signatureLen - expQsSigLen;
    if (!params.isEcdsa && signatureLen != sigLen)
        goto exit;
    if (params.isEcdsa && (signatureLen > sigLen || tradSigLen < 8))
        goto exit;

    status = CRYPTO_INTERFACE_QS_compositeBuildMprime(
        &params, pContext, contextLen, pPreHashedMessage,
        preHashedMessageLen, &pMprime, &mPrimeLen);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_SIG_streamingInit(
        pKey->pQsCtx, TRUE, 0, (ubyte *) params.pLabel, params.labelLen);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_SIG_streamingUpdate(pKey->pQsCtx, pMprime, mPrimeLen);
    if (OK != status)
        goto exit;

    status = CRYPTO_INTERFACE_QS_SIG_streamingVerifyFinal(
        pKey->pQsCtx, pSignature, expQsSigLen, &vStatus);
    if (OK != status || vStatus)
    {
        if (OK == status)
            *pVerifyStatus = vStatus;
        goto exit;
    }

    if (params.isEcdsa)
    {
        status = CRYPTO_INTERFACE_EC_getElementByteStringLenAux(pKey->key.pECC, &elementLen);
        if (OK != status)
            goto exit;
        status = DIGI_MALLOC((void **) &pRawSig, 2 * elementLen);
        if (OK != status)
            goto exit;
        status = CRYPTO_INTERFACE_QS_compositeDecodeEcdsaSignature(
            pSignature + expQsSigLen, tradSigLen, elementLen, pRawSig);
        if (OK != status)
            goto exit;

        status = CRYPTO_INTERFACE_ECDSA_verifyMessageExt(
            MOC_ECC(hwAccelCtx) pKey->key.pECC, params.tradHashAlgo, pMprime, mPrimeLen,
            pRawSig, 2 * elementLen, pVerifyStatus, NULL);
    }
    else if (pKey->clAlg < cid_RSA_2048_PKCS15)
    {
        status = CRYPTO_INTERFACE_ECDSA_verifyMessageExt(
            MOC_ECC(hwAccelCtx) pKey->key.pECC, params.tradHashAlgo, pMprime, mPrimeLen,
            pSignature + expQsSigLen, tradSigLen, pVerifyStatus, NULL);
    }
    else if (cid_RSA_2048_PKCS15 == pKey->clAlg || cid_RSA_3072_PKCS15 == pKey->clAlg || cid_RSA_4096_PKCS15 == pKey->clAlg)
    {
        intBoolean validBool = FALSE;
        status = CRYPTO_INTERFACE_RSA_verifyData(
            MOC_RSA(hwAccelCtx) pKey->key.pRSA, pMprime, mPrimeLen, params.tradHashAlgo,
            pSignature + expQsSigLen, tradSigLen, &validBool, NULL);
        *pVerifyStatus = validBool ? 0 : 1;
    }
    else
    {
        ubyte4 saltLen = (ht_sha384 == params.tradHashAlgo) ?
                         SHA384_RESULT_SIZE :
                         ((ht_sha512 == params.tradHashAlgo) ?
                          SHA512_RESULT_SIZE : SHA256_RESULT_SIZE);
        status = CRYPTO_INTERFACE_PKCS1_rsaPssVerify(
            MOC_RSA(hwAccelCtx) (randomContext *) pKey->key.pRSA, params.tradHashAlgo,
            MOC_PKCS1_ALG_MGF1, params.tradHashAlgo, pMprime, mPrimeLen,
            pSignature + expQsSigLen, tradSigLen, saltLen, pVerifyStatus);
    }
    
exit:

    if (NULL != pMprime)
        (void) DIGI_MEMSET_FREE(&pMprime, mPrimeLen);
    if (NULL != pRawSig)
        (void) DIGI_MEMSET_FREE(&pRawSig, 2 * elementLen);

    return status;
}
#endif /* defined(__ENABLE_DIGICERT_PQC__) && defined(__ENABLE_DIGICERT_PQC_SIG__) && defined(__ENABLE_DIGICERT_PQC_SIG_STREAMING__) */
