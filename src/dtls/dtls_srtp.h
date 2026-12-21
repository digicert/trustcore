/*
 * dtls_srtp.h
 *
 * DTLS_SRTP Definitions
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
#ifndef __DTLS_SRTP_H__
#define __DTLS_SRTP_H__

#if defined(__ENABLE_DIGICERT_DTLS_SERVER__) || defined(__ENABLE_DIGICERT_DTLS_CLIENT__)
#if defined (__ENABLE_DIGICERT_DTLS_SRTP__)

#ifdef __cplusplus
extern "C" {
#endif

/*------------------------------------------------------------------*/

#define SRTP_MAX_KEY_SIZE           (32)
#define SRTP_MAX_SALT_SIZE          (14)

enum {
    E_SRTP_AES_128_CM_SHA1_80   = 0x0001,
    E_SRTP_AES_128_CM_SHA1_32   = 0x0002,
    E_SRTP_NULL_SHA1_80         = 0x0005,
    E_SRTP_NULL_SHA1_32         = 0x0006,
    /* AES-GCM profile numbers still not determined
    http://www.iana.org/assignments/srtp-protection/srtp-protection.xhtml#srtp-protection-1
    */
    E_SRTP_AES_128_GCM_8        = 0x000A,
    E_SRTP_AES_128_GCM_12       = 0x000B,
    E_SRTP_AES_256_GCM_8        = 0x000C,
    E_SRTP_AES_256_GCM_12       = 0x000D,
};

#define CLIENT_MASTER_KEY(pMaterial, keySize, saltSize)      ((ubyte*)(pMaterial))
#define SERVER_MASTER_KEY(pMaterial, keySize, saltSize)      (((ubyte*)(pMaterial)) + (keySize))
#define CLIENT_MASTER_SALT(pMaterial, keySize, saltSize)     (((ubyte*)(pMaterial)) + 2 * (keySize))
#define SERVER_MASTER_SALT(pMaterial, keySize, saltSize)     (((ubyte*)(pMaterial)) + 2 * (keySize) + (saltSize))


#ifdef __cplusplus
}
#endif

#endif /* defined (__ENABLE_DIGICERT_DTLS_SRTP__) */
#endif /* defined(__ENABLE_DIGICERT_DTLS_SERVER__) || defined(__ENABLE_DIGICERT_DTLS_CLIENT__) */
#endif /* __DTLS_SRTP_H__ */
