/*
 * crypto_interface_qs_composite.h
 *
 * Composite signature APIs for quantum safe and classical crypto.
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

/**
@file       crypto_interface_qs_composite.h
@brief      Cryptographic Interface header file for declaring common Quantum Safe methods.

@filedoc    crypto_interface_qs_composite.h
*/
#ifndef __CRYPTO_INTERFACE_QS_COMPOSITE_HEADER__
#define __CRYPTO_INTERFACE_QS_COMPOSITE_HEADER__

#include "../common/mtypes.h"
#include "../common/mocana.h"
#include "../crypto/hw_accel.h"
#include "../common/mdefs.h"
#include "../common/merrors.h"
#include "../common/random.h"
#include "../crypto/pubcrypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief    Gets the signature length for a composite signature.
 *
 * @details  Gets the signature length for a composite signature.
 *
 * @param pKey          The composite key of type \c akt_hybrid.
 * @param pSignatureLen Contents will be set to the maximum encoded signature
 *                      length in bytes; ECDSA signatures may be shorter.
 *
 * @return   \c OK (0) if successful, otherwise a negative number
 *           error code from merrors.h.
 */
MOC_EXTERN MSTATUS CRYPTO_INTERFACE_QS_compositeGetSigLen(
    MOC_ASYM(hwAccelDescr hwAccelCtx)
    AsymmetricKey *pKey,
    ubyte4 *pSignatureLen
);

/**
 * @brief    Computes the RFC 10073 pre-hash for a composite key.
 *
 * @details  The output length and hash algorithm are selected from the
 *           composite key's algorithm identifiers.
 *
 * @param pKey                 The composite key of type \c akt_hybrid.
 * @param pMessage             The message to be pre-hashed.
 * @param messageLen           The message length in bytes.
 * @param pPreHashedMessage    Buffer for the pre-hashed message.
 * @param bufferSize           The length of the pre-hash buffer.
 * @param pPreHashedMessageLen Contents will be set to the pre-hash length.
 */
MOC_EXTERN MSTATUS CRYPTO_INTERFACE_QS_compositePreHashMessage(
    MOC_ASYM(hwAccelDescr hwAccelCtx)
    AsymmetricKey *pKey,
    const ubyte *pMessage,
    ubyte4 messageLen,
    ubyte *pPreHashedMessage,
    ubyte4 bufferSize,
    ubyte4 *pPreHashedMessageLen
);

/**
 * @brief Gets the RFC 10073 pre-hash algorithm for a composite key.
 *
 * @param pKey      The composite key of type \c akt_hybrid.
 * @param pHashAlgo Receives the corresponding \c ht_* hash identifier.
 *
 * @return \c OK (0) if successful, otherwise an error code from merrors.h.
 */
MOC_EXTERN MSTATUS CRYPTO_INTERFACE_QS_compositeGetPreHashAlgorithm(
    AsymmetricKey *pKey,
    ubyte4 *pHashAlgo
);

/**
 * @brief    Computes a composite signature.
 *
 * @details  Computes a composite signature.
 *
 * @param pKey          The composite private key of type \c akt_hybrid.
 * @param rngFun        Function pointer to a random number generation function.
 *                      Required for some composite signature definitions.
 *                  
 * @param rngArg        Input data or context into the random number generation function.
 *                      This must be a \c randomContext* type for RSA-PSS composite signatures.
 * @param pContext      RFC 10073 application context, or \c NULL when unavailable
 *                      (then \c contextLen must be 0).
 * @param contextLen    Application context length in bytes (maximum 255).
 * @param pPreHashedMessage The RFC 10073 pre-hashed input.
 * @param preHashedMessageLen The pre-hashed input length in bytes.
 * @param pSignature    Buffer to hold the resulting signature.
 * @param bufferSize    The length of the signature buffer in bytes.
 * @param pSignatureLen Contents will be set to the resulting signature length in bytes.      
 *
 * @return   \c OK (0) if successful, otherwise a negative number
 *           error code from merrors.h.
 */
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
);
 
 /**
 * @brief    Verifies a composite signature.
 *
 * @details  Verifies a composite signature.
 *
 * @param pKey          The composite public key of type \c akt_hybrid.
 * @param pContext      RFC 10073 application context, or \c NULL when unavailable
 *                      (then \c contextLen must be 0).
 * @param contextLen    Application context length in bytes (maximum 255).
 * @param pPreHashedMessage The RFC 10073 pre-hashed input.
 * @param preHashedMessageLen The pre-hashed input length in bytes.
 * @param pSignature    The signature to be verified.
 * @param signatureLen  The length of the signature in bytes.
 * @param pVerifyStatus Contents will be set to 0 for a valid signature
 *                      and non-zero otherwise.      
 *
 * @warning    Be sure to check for both a return status of \c OK and a \c pVerifyStatus
 *             of \c 0 before accepting that a signature is valid.
 *
 * @return   \c OK (0) if successful, otherwise a negative number
 *           error code from merrors.h.
 */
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
);

#ifdef __cplusplus
}
#endif

#endif /* __CRYPTO_INTERFACE_QS_COMPOSITE_HEADER__ */
