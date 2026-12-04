/*
 * mtc_example.c
 *
 * Example MTC validation flow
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

#include <stdarg.h>
#include <stdio.h>

#include "common/moptions.h"
#include "common/mtypes.h"
#include "common/merrors.h"
#include "common/debug_console.h"
#include "crypto/cert_store.h"
#include "crypto/ca_mgmt.h"
#include "crypto/pubcrypto.h"

/*------------------------------------------------------------------*/

#define MTC_EXAMPLE_DEFAULT_LOOP_TIME_SECONDS       (5)
#define MTC_EXAMPLE_MAX_MTC_CA_COUNT                (10)
#define MTC_EXAMPLE_MAX_ALIAS_COUNT                 (10)

/*------------------------------------------------------------------*/

typedef struct
{
    certStorePtr pStore;
    ubyte4 loopTimeSeconds;
    sbyte *ppAliases[MTC_EXAMPLE_MAX_ALIAS_COUNT];
    ubyte4 aliasCount;
} MtcExampleContext;

/*------------------------------------------------------------------*/

static MSTATUS MTC_EXAMPLE_deleteContext(
    MtcExampleContext **ppContext)
{
    MSTATUS status = OK, fstatus;

    if (NULL == ppContext || NULL == *ppContext)
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    if (NULL != (*ppContext)->pStore)
    {
        fstatus = CERT_STORE_releaseStore(&(*ppContext)->pStore);
        if (OK == status)
            status = fstatus;
    }

    fstatus = DIGI_FREE((void **) ppContext);
    if (OK == status)
        status = fstatus;

exit:
    return status;
}

/*------------------------------------------------------------------*/

static MSTATUS MTC_EXAMPLE_createContext(
    MtcExampleContext **ppContext)
{
    MSTATUS status, fstatus;
    MtcExampleContext *pCtx = NULL;

    if (NULL == ppContext)
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    status = DIGI_CALLOC((void **) &pCtx, 1, sizeof(MtcExampleContext));
    if (OK != status)
    {
        goto exit;
    }

    status = CERT_STORE_createStore(&pCtx->pStore);
    if (OK != status)
    {
        goto exit;
    }

    pCtx->loopTimeSeconds = MTC_EXAMPLE_DEFAULT_LOOP_TIME_SECONDS;
    pCtx->aliasCount = 0;

    *ppContext = pCtx; pCtx = NULL;

exit:

    if (NULL != pCtx)
    {
        fstatus = MTC_EXAMPLE_deleteContext(&pCtx);
        if (OK == status)
            status = fstatus;
    }

    return status;
}

/*------------------------------------------------------------------*/

static MSTATUS MTC_EXAMPLE_displayHelp(
    sbyte *pProg,
    sbyte *pErrStringFormat,
    ...)
{
    char pBuffer[1024];
    printf("  Usage: %s [Options]\n", pProg);
    printf("  Options:\n");
    printf("    --help                                              Display this help menu\n");
    printf("    --ca_cert <path>                                    Add a CA certificate from the specified path\n");
    printf("    --alias <alias>                                     Specify an alias for the MTC and key pair\n");
    printf("    --key <path>                                        Associate a private key to the specified alias\n");
    printf("    --cert <path>                                       Associate a certificate to the specified alias\n");
    printf("    --loop_time <seconds>                               Set the loop time in seconds (default: %d)\n", MTC_EXAMPLE_DEFAULT_LOOP_TIME_SECONDS);
    printf("\n");
    if (NULL != pErrStringFormat)
    {
        va_list args;
        va_start(args, pErrStringFormat);
        vsnprintf(pBuffer, sizeof(pBuffer), pErrStringFormat, args);
        va_end(args);
        printf("ERROR: %s\n", pBuffer);
        return ERR_INVALID_ARG;
    }
    return OK;
}

/*------------------------------------------------------------------*/

static MSTATUS MTC_EXAMPLE_addCaCert(
    MtcExampleContext *pContext,
    const char *pCaCertPath)
{
    MSTATUS status = OK;
    ubyte *pCaCert = NULL, *pDecoded = NULL;
    ubyte4 caCertLen = 0, decodedLen = 0;

    if (NULL == pContext || NULL == pCaCertPath)
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    status = DIGICERT_readFile(pCaCertPath, &pCaCert, &caCertLen);
    if (OK != status)
    {
        goto exit;
    }

    status = CA_MGMT_decodeCertificate(
        pCaCert, caCertLen, &pDecoded, &decodedLen);
    if (OK != status)
    {
        /* Assume the certificate is in DER format */
        pDecoded = pCaCert;
        decodedLen = caCertLen;
    }

    status = CERT_STORE_addTrustPoint(pContext->pStore, pDecoded, decodedLen);
    if (OK != status)
    {
        goto exit;
    }

exit:

    if (NULL != pDecoded && pDecoded != pCaCert)
    {
        DIGI_FREE((void **) &pDecoded);
    }

    if (NULL != pCaCert)
    {
        DIGICERT_freeReadFile(&pCaCert);
    }

    return status;
}

/*------------------------------------------------------------------*/

static MSTATUS MTC_EXAMPLE_addKeyAndCert(
    MtcExampleContext *pContext,
    const char *pAlias,
    const char *pKeyPath,
    const char *pCertPath)
{
    MSTATUS status = OK;
    ubyte *pKey = NULL, *pCert = NULL, *pDecoded = NULL, *pIter = NULL, *pKeyBlob = NULL;
    ubyte4 keyLen = 0, certLen = 0, decodedLen = 0, keyBlobLen = 0;
    AsymmetricKey asymKey = { 0 };

    CRYPTO_initAsymmetricKey(&asymKey);

    if (NULL == pContext || NULL == pAlias || NULL == pKeyPath || NULL == pCertPath)
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    status = DIGICERT_readFile(pKeyPath, &pKey, &keyLen);
    if (OK != status)
    {
        goto exit;
    }

    status = CRYPTO_deserializeAsymKey(pKey, keyLen, NULL, &asymKey);
    if (OK != status)
    {
        goto exit;
    }

    status = CRYPTO_serializeAsymKey(
        &asymKey, mocanaBlobVersion2, &pKeyBlob, &keyBlobLen);
    if (OK != status)
    {
        goto exit;
    }

    status = DIGICERT_readFile(pCertPath, &pCert, &certLen);
    if (OK != status)
    {
        goto exit;
    }

    if ('-' == *pCert)
    {
        /* Assume the certificate is in PEM format */
        /* Keep iterating forward until we see -----BEGIN CERTIFICATE----- header */
        pIter = pCert;
        while (pIter < pCert + certLen && 0 != DIGI_STRNCMP((char *) pIter, "-----BEGIN CERTIFICATE-----", 27))
        {
            pIter++;
            certLen--;
        }

        status = CA_MGMT_decodeCertificate(
            pIter, certLen, &pDecoded, &decodedLen);
        if (OK != status)
        {
            goto exit;
        }
    }
    else
    {
        /* Assume the certificate is in DER format */
        pDecoded = pCert;
        decodedLen = certLen;
    }

    status = CERT_STORE_addIdentityEx(
        pContext->pStore,
        (ubyte *) pAlias, DIGI_STRLEN(pAlias),
        pDecoded, decodedLen, pKeyBlob, keyBlobLen);
    if (OK != status)
    {
        goto exit;
    }

    /* Add alias to the context - assume its safe to store a reference to alias
     * pointer */
    if (pContext->aliasCount < MTC_EXAMPLE_MAX_ALIAS_COUNT)
    {
        pContext->ppAliases[pContext->aliasCount] = (sbyte *) pAlias;
        pContext->aliasCount++;
    }
    else
    {
        status = ERR_BUFFER_OVERFLOW;
        goto exit;
    }

exit:
    if (NULL != pKeyBlob)
    {
        DIGI_FREE((void **) &pKeyBlob);
    }
    if (NULL != pKey)
    {
        DIGICERT_freeReadFile(&pKey);
    }

    if (NULL != pDecoded && pDecoded != pCert)
    {
        DIGI_FREE((void **) &pDecoded);
    }

    if (NULL != pCert)
    {
        DIGICERT_freeReadFile(&pCert);
    }

    return status;
}

/*------------------------------------------------------------------*/

static MSTATUS MTC_EXAMPLE_parseArgs(
    int argc,
    char *ppArgv[],
    MtcExampleContext *pContext)
{
    MSTATUS status = OK;
    int i;
    sbyte *pCurAlias = NULL;
    sbyte *pCurKeyPath = NULL;
    sbyte *pCurCertPath = NULL;

    if (NULL == pContext)
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    i = 1;
    while (i < argc)
    {
        if (0 == DIGI_STRCMP(ppArgv[i], "--help"))
        {
            status = MTC_EXAMPLE_displayHelp(ppArgv[0], NULL);
            goto exit;
        }
        else if (0 == DIGI_STRCMP(ppArgv[i], "--ca_cert"))
        {
            i++;
            if (i >= argc)
            {
                status = MTC_EXAMPLE_displayHelp(ppArgv[0], "Missing argument for --ca_cert");
                goto exit;
            }

            status = MTC_EXAMPLE_addCaCert(pContext, ppArgv[i]);
            if (OK != status)
            {
                goto exit;
            }
        }
        else if (0 == DIGI_STRCMP(ppArgv[i], "--alias"))
        {
            i++;
            if (i >= argc)
            {
                status = MTC_EXAMPLE_displayHelp(ppArgv[0], "Missing argument for --alias");
                goto exit;
            }

           pCurAlias = ppArgv[i];
        }
        else if (0 == DIGI_STRCMP(ppArgv[i], "--key"))
        {
            i++;
            if (i >= argc)
            {
                status = MTC_EXAMPLE_displayHelp(ppArgv[0], "Missing argument for --key");
                goto exit;
            }

            pCurKeyPath = ppArgv[i];
        }
        else if (0 == DIGI_STRCMP(ppArgv[i], "--cert"))
        {
            i++;
            if (i >= argc)
            {
                status = MTC_EXAMPLE_displayHelp(ppArgv[0], "Missing argument for --cert");
                goto exit;
            }

            pCurCertPath = ppArgv[i];
        }
        else if (0 == DIGI_STRCMP(ppArgv[i], "--loop_time"))
        {
            i++;
            if (i >= argc)
            {
                status = MTC_EXAMPLE_displayHelp(ppArgv[0], "Missing argument for --loop_time");
                goto exit;
            }

            pContext->loopTimeSeconds = (ubyte4) DIGI_ATOL(ppArgv[i], NULL);
        }
        else
        {
            status = MTC_EXAMPLE_displayHelp(ppArgv[0], "Unknown argument: ", ppArgv[i]);
            goto exit;
        }

        if (NULL != pCurAlias && NULL != pCurKeyPath && NULL != pCurCertPath)
        {
            status = MTC_EXAMPLE_addKeyAndCert(
                pContext, pCurAlias, pCurKeyPath, pCurCertPath);
            if (OK != status)
            {
                goto exit;
            }

            pCurAlias = NULL;
            pCurKeyPath = NULL;
            pCurCertPath = NULL;
        }

        i++;
    }

exit:
    return status;
}

/*------------------------------------------------------------------*/

static MSTATUS MTC_EXAMPLE_validateAllIdentities(MtcExampleContext *pContext)
{
    MSTATUS status = OK;
    ubyte4 i;
    AsymmetricKey *pIdentityKey = NULL;
    SizedBuffer **ppCertificates = NULL;
    sbyte4 *pNumCertificates = NULL;

    /* Validation logic for all identities goes here */

    for (i = 0; i < pContext->aliasCount; i++)
    {
        printf("Validating Alias %u: %s\n", i, pContext->ppAliases[i]);

        status = CERT_STORE_findIdentityByAliasCertTypes(
            pContext->pStore,
            (ubyte *) pContext->ppAliases[i],
            DIGI_STRLEN(pContext->ppAliases[i]),
            &pIdentityKey,
            &ppCertificates,
            &pNumCertificates);
        if (OK != status)
        {
            DEBUG_ERROR(DEBUG_COMMON, (sbyte *) "CERT_STORE_findIdentityByAliasCertTypes() returns status = ", status);
            goto exit;
        }

        if (NULL != ppCertificates)
        {
            if (NULL != ppCertificates[CERT_STORE_IDENTITY_CERT_TYPE_MTC_STANDALONE])
            {
                printf("Validating MTC standalone certificate for Alias %u: %s\n", i, pContext->ppAliases[i]);
            }

            if (NULL != ppCertificates[CERT_STORE_IDENTITY_CERT_TYPE_MTC_LANDMARK])
            {
                printf("Validating MTC landmark certificate for Alias %u: %s\n", i, pContext->ppAliases[i]);
            }
        }
    }

exit:
    return status;
}

/*------------------------------------------------------------------*/

static MSTATUS MTC_EXAMPLE_replicateSSLUsage(MtcExampleContext *pContext)
{
    MSTATUS status = OK;
    void *pCookie = NULL;
    ubyte4 index = 0;
    ubyte4 byteIndex;
    const ubyte *pCaId = NULL;
    ubyte4 caIdLen = 0;
    AsymmetricKey *pIdentityKey = NULL;
    SizedBuffer *pCertificates = NULL;
    sbyte4 numCertificates = 0;
    ubyte4 certType = 0;

    /* Replication logic for SSL usage goes here */

    /* Iterate over all MTC CA configurations to extract MTC CA ID. This will
     * be used when constructing the trust anchor extension in the
     * client hello */
    while (OK == (status = CERT_STORE_traverseMtcCaIds(
                      pContext->pStore, &pCookie, &index, &pCaId, &caIdLen)))
    {
        if (NULL == pCaId)
            break;

        printf("MTC CA ID (%u bytes):", caIdLen);
        for (byteIndex = 0; byteIndex < caIdLen; byteIndex++)
            printf(" %02x", pCaId[byteIndex]);
        printf("\n");

        /* Search for identities associated with this MTC CA ID. This will be
         * used by the server to find MTC standalone/landmark certificate */
        status = CERT_STORE_findIdentityByMtcCaId(
            pContext->pStore, pCaId, caIdLen,
            CERT_STORE_IDENTITY_CERT_TYPE_ARRAY_SIZE, NULL, 0,
            &pIdentityKey, &pCertificates, &numCertificates, &certType, NULL);
        if (OK == status)
        {
            printf("  found %s leaf certificate for this CA ID\n",
                   (CERT_STORE_IDENTITY_CERT_TYPE_MTC_STANDALONE == certType) ?
                       "standalone" : "landmark-relative");
        }
        else if (ERR_CERT_NOT_FOUND == status)
        {
            printf("  no identity found for this CA ID\n");
        }
        else
        {
            DEBUG_ERROR(DEBUG_COMMON, (sbyte *) "CERT_STORE_findIdentityByMtcCaId() returns status = ", status);
            goto exit;
        }
    }

exit:
    return status;
}

/*------------------------------------------------------------------*/

static MSTATUS MTC_EXAMPLE_mainLoop(MtcExampleContext *pContext)
{
    MSTATUS status = OK;
    ubyte4 i;
    AsymmetricKey *pIdentityKey = NULL;
    SizedBuffer **ppCertificates = NULL;
    sbyte4 *pNumCertificates = NULL;

    while (1)
    {
        /* Main loop logic here */
        printf("MTC_EXAMPLE_mainLoop() running with loop time = %u seconds\n", pContext->loopTimeSeconds);

        printf("Starting validation of all identities...\n");
        status = MTC_EXAMPLE_validateAllIdentities(pContext);
        if (OK != status)
        {
            DEBUG_ERROR(DEBUG_COMMON, (sbyte *) "MTC_EXAMPLE_validateAllIdentities() returns status = ", status);
            goto exit;
        }

        printf("Starting replication of SSL usage...\n");
        status = MTC_EXAMPLE_replicateSSLUsage(pContext);
        if (OK != status)
        {
            DEBUG_ERROR(DEBUG_COMMON, (sbyte *) "MTC_EXAMPLE_replicateSSLUsage() returns status = ", status);
            goto exit;
        }

        RTOS_sleepMS(pContext->loopTimeSeconds * 1000);
    }

exit:
    return status;
}

/*------------------------------------------------------------------*/

int main(int argc, char *ppArgv[])
{
    MSTATUS status, fstatus;
    MtcExampleContext *pContext = NULL;

    status = DIGICERT_initDigicert();
    if (OK != status)
    {
        DEBUG_ERROR(DEBUG_COMMON, (sbyte *) "DIGICERT_initDigicert() returns status = ", status);
        goto exit;
    }

    status = MTC_EXAMPLE_createContext(&pContext);
    if (OK != status)
    {
        DEBUG_ERROR(DEBUG_COMMON, (sbyte *) "MTC_EXAMPLE_createContext() returns status = ", status);
        goto exit;
    }

    status = MTC_EXAMPLE_parseArgs(argc, ppArgv, pContext);
    if (OK != status)
    {
        DEBUG_ERROR(DEBUG_COMMON, (sbyte *) "MTC_EXAMPLE_parseArgs() returns status = ", status);
        goto exit;
    }

    status = MTC_EXAMPLE_mainLoop(pContext);
    if (OK != status)
    {
        DEBUG_ERROR(DEBUG_COMMON, (sbyte *) "MTC_EXAMPLE_mainLoop() returns status = ", status);
        goto exit;
    }

exit:

    fstatus = MTC_EXAMPLE_deleteContext(&pContext);
    if (OK == status)
        status = fstatus;

    fstatus = DIGICERT_freeDigicert();
    if (OK == status)
        status = fstatus;

    return (OK == status) ? 0 : 1;
}