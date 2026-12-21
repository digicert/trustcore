/*
 * dtls_example.c
 *
 * Implementation of an asynchronous DTLS server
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

#if defined(__ENABLE_DIGICERT_DTLS_SERVER_EXAMPLE__) && !defined(__ENABLE_DIGICERT_DTLS_CLIENT_EXAMPLE__)
#if defined(__ENABLE_DIGICERT_EXAMPLES__) || defined(__ENABLE_DIGICERT_BIN_EXAMPLES__)

#include "../common/mtypes.h"
#include "../common/mdefs.h"
#include "../common/merrors.h"
#include "../common/mrtos.h"
#include "../common/mudp.h"
#include "../common/mocana.h"
#include "../common/debug_console.h"
#include "../crypto/hw_accel.h"
#include "../crypto/ca_mgmt.h"
#include "../common/sizedbuffer.h"
#include "../crypto/cert_store.h"
#include "../ssl/ssl.h"
#include "../dtls/dtls.h"
#include "../common/timer.h"

#include "../common/random.h"
#include "../crypto/ca_mgmt.h"
#include "../crypto/pkcs_key.h"

#ifdef __ENABLE_DIGICERT_ECC__
#include "../crypto/primefld.h"
#include "../crypto/primeec.h"
#endif

#ifdef __ENABLE_DIGICERT_TAP__
#include "../smp/smp_cc.h"
#include "../tap/tap_api.h"
#include "../tap/tap_utils.h"
#include "../tap/tap_smp.h"
#include "../crypto/mocasym.h"
#include "../crypto/mocasymkeys/tap/rsatap.h"
#include "../crypto/mocasymkeys/tap/ecctap.h"
#include "../crypto_interface/cryptointerface.h"
#endif /* __ENABLE_DIGICERT_TAP__ */

/*------------------------------------------------------------------*/

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "ssl_cert_utils.h"


#define LINE_SIZE                       (1000)
#if defined(__ENABLE_DIGICERT_EXAMPLE_INTEROP_TEST__)
#define MAX_SSL_CONNECTIONS_ALLOWED     (1000)
#else
    #if defined(__ENABLE_ERR_SSL_NO_CIPHER_MATCH__)
        #define MAX_SSL_CONNECTIONS_ALLOWED (300)
    #else
        #define MAX_SSL_CONNECTIONS_ALLOWED (10)
    #endif
#endif

/* udp packet buffer size */
#define MOC_UDP_BUFFER_SIZE           (4096)

/* Longest wait for a datagram before the receive loop checks its timers again. */
#define DTLS_EXAMPLE_POLL_TIMEOUT_MS  (50)

/* UDP counterpart of TCP_READ_AVL_EX: returns as soon as a datagram is readable. */
static void
DTLS_EXAMPLE_waitForData(void *pUdpDescr, ubyte4 msTimeout)
{
#if defined(UDP_selReadAvl)
    void *pUdpList[1];

    pUdpList[0] = pUdpDescr;
    (void) UDP_selReadAvl(pUdpList, 1, msTimeout);
#else
    MOC_UNUSED(pUdpDescr);
    RTOS_sleepMS(msTimeout);
#endif
}

/*------------------------------------------------------------------*/
/* Hard coded parameter defaults.                                   */
/*------------------------------------------------------------------*/
#define DEFAULT_KEYSTORE_DIRECTIORY 	"../keystore/"
//#define DTLS_S_DEF_PORT           	SSL_DEFAULT_TCPIP_PORT
#define DTLS_S_DEF_PORT           		(1440)
#define DTLS_S_DEF_KEYSTORE       		DEFAULT_KEYSTORE_DIRECTIORY
#define DTLS_S_DEF_SERVERNAME    		"webapptap.securitydemos.net"

#if (defined(__ENABLE_DIGICERT_ECC__))
#define DTLS_S_DEF_SERVERCERT           "ECCCertCA384.der"
#if (defined(__ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__))
#define DTLS_S_DEF_SERVERBLOB           "ECCCertCA384Key.pem"
#else
#define DTLS_S_DEF_SERVERBLOB           "ECCCertCA384Key.dat"
#endif
#define DTLS_S_DEF_TRUSTCERT            "ClientECCCertCA384.der"

#else
#define DTLS_S_DEF_SERVERCERT    		"RSACertCA.der"
#define DTLS_S_DEF_SERVERBLOB    		"RSACertCAKey.dat"
#define DTLS_S_DEF_TRUSTCERT            "ClientRSACert.der"
#endif

#ifdef __ENABLE_DIGICERT_TAP__
#include "../common/tpm2_path.h"
#define DEF_TAP_KEYSOURCE           "TPM2"
#endif /* __ENABLE_DIGICERT_TAP__ */

/*------------------------------------------------------------------*/
/* Parameters filled in from args (or elsewhere)                    */
/*------------------------------------------------------------------*/
static unsigned short  dtls_s_ServerPort     = DTLS_S_DEF_PORT;
static char * 		   dtls_s_ServerName     = NULL;
static char * 		   dtls_s_KeyStore       = NULL;
static char * 		   dtls_s_ServerCert     = NULL;
static char * 		   dtls_s_ServerBlob     = NULL;
static char *          dtls_s_ServerCaCert   = NULL;
static intBoolean      dtls_s_getArgs_called = 0;

#if (defined(__ENABLE_DIGICERT_TAP__))
static char *          dtls_s_tap_configFile      = NULL;
static sbyte *         dtls_s_tap_keySource       = NULL;

static ubyte2          dtls_s_ssls_TapProvider    = 0;

static TAP_EntityCredentialList *g_pTapEntityCred = NULL;
static TAP_CredentialList       *g_pTapKeyCred    = NULL;
static TAP_ModuleList g_moduleList                = { 0 };
#endif

static unsigned short  dtls_s_resumption     = 0;
#if (defined(__ENABLE_DIGICERT_TLS13__))
static unsigned short  dtls_s_key_update     = 0;
static unsigned short  dtls_s_post_auth      = 0;
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__)) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
static sbyte4  dtls_s_maxEarlyDataSize  = 0;
static sbyte4  dtls_s_recvEarlyDataSize = 0;
#endif
#endif

static certStorePtr pSslCertStore;
static ubyte *receiveTimer;

static RootCertInfo gDtlsRootCerts[] =
{
		{kRSACertIdx, DTLS_S_DEF_TRUSTCERT, 0, 0 }
};

#define myPrintNL(a) { \
	DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)a); }
#define myPrintInt(a,b) { \
	DEBUG_PRINTSTR1INT1(DEBUG_DTLS_EXAMPLE, (sbyte*)a, b); }
#define myPrintIntNL(a,b) { \
	DEBUG_PRINTSTR1INT1(DEBUG_DTLS_EXAMPLE, \
	(sbyte*)a,b); DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)""); }
#define myPrintStringNL(a,b) { \
	DEBUG_PRINT2(DEBUG_DTLS_EXAMPLE, (sbyte*)a, \
	(sbyte*)b); DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE, (sbyte*)""); }
#define myPrintError(a,b) { \
	DEBUG_PRINT(DEBUG_DTLS_EXAMPLE, (sbyte*)"----------------> ERROR::"); \
	DEBUG_ERROR(DEBUG_DTLS_EXAMPLE, a,b); }
#define myPrintStringError(a,b) { \
	DEBUG_PRINT(DEBUG_DTLS_EXAMPLE, (sbyte*)"----------------> ERROR::"); \
	DEBUG_PRINT2(DEBUG_DTLS_EXAMPLE, a, b); \
	DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)""); }

/*------------------------------------------------------------------*/
intBoolean  isBreakSignalRequest = FALSE;

#if defined(WIN32)

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400
#include <windows.h>

#if defined(_DEBUG)
#include <crtdbg.h>
#endif

/*------------------------------------------------------------------*/

static BOOL WINAPI HandlerRoutine(DWORD dw)
{
    MOC_UNUSED(dw);
    isBreakSignalRequest = TRUE;
    return TRUE;
}
#endif

static MSTATUS receiveTimerCallbackFunc(void *s, ubyte* type);

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_TLS13_PSK__
static intBoolean     ssls_useExternalPsk   = 0;
static ubyte*         g_pPSK                = NULL;
static ubyte4         g_pPSKLen             = 0;
static sbyte*         g_pServerInfo         = NULL;
static ubyte4         g_serverInfoLength    = 0;
static ubyte*         g_pPSKIdentity        = NULL;
static ubyte4         g_pPSKIdentityLength  = 0;

static tls13PSK externalPsk = 
{
    .isExternal = 1,
    .isPSKavailable = 1,
    .pskTLS13LifetimeHint = 0,
    .pskTLS13AgeAdd = 0,
    .pskTLS13 = {
        0x65, 0x78, 0x74, 0x65, 0x72, 0x6e, 0x61, 0x6c,
        0x20, 0x70, 0x73, 0x6b
    },
    .pskTLS13Length = 12,
    .pskTLS13Identity = (ubyte *) "External TLS 1.3 PSK",
    .pskTLS13IdentityLength = 20,
    .obfuscatedTicketAge = 0,
    .hashAlgo = TLS_SHA256,
    .startTime = { 0 },
    .maxEarlyDataSize = 10000,
    .pSelectedTlsVersion = (SSL3_MAJORVERSION << 8) | DTLS13_MINORVERSION,
    .selectedCipherSuiteId = 0x1301
};

static sbyte4
SSL_EXAMPLE_funcPtrDeletePSK(sbyte4 connectionInstance,
                                     sbyte *pServerName, ubyte4 serverNameLen,
                                     ubyte *pIdentityPSK, ubyte4 identityLengthPSK,
                                     ubyte *ppsk)
{
    if (g_pPSK != NULL)
    {
        (void) DIGI_FREE((void **)&g_pPSK);
    }

    if (g_pPSKIdentity != NULL)
    {
        (void) DIGI_FREE((void **)&g_pPSKIdentity);
    }
    return OK;
}

static sbyte4
SSL_EXAMPLE_funcPtrSavePSK(sbyte4 connectionInstance,
                                     ubyte *pServerName, ubyte4 serverNameLen,
                                     ubyte *pIdentityPSK, ubyte4 identityLengthPSK,
                                     ubyte *pPsk, ubyte4 pskLen)
{
    MSTATUS status = OK;

    /* In this application, we store only one PSK.
     * Free, before allocating
     */
    if (g_pPSK != NULL)
    {
        DIGI_FREE((void **)&g_pPSK);
    }

    if (g_pPSKIdentity != NULL)
    {
        DIGI_FREE((void **)&g_pPSKIdentity);
    }

    /* Allocate memory and copy the data */
    if (OK > (status = DIGI_MALLOC((void **)&g_pPSK, pskLen)))
    {
        goto exit;
    }

    if (OK > (status = DIGI_MEMCPY(g_pPSK, pPsk, pskLen)))
    {
        goto exit;
    }

    if (OK > (status = DIGI_MALLOC((void **)&g_pPSKIdentity, identityLengthPSK)))
    {
        goto exit;
    }

    if (OK > (status = DIGI_MEMCPY(g_pPSKIdentity, pIdentityPSK, identityLengthPSK)))
    {
        goto exit;
    }

    g_pPSKIdentityLength = identityLengthPSK;
    g_pServerInfo        = pServerName;
    g_serverInfoLength   = serverNameLen;
    g_pPSKLen            = pskLen;

exit:
    return status;
}

static sbyte4
SSL_EXAMPLE_funcPtrLookupPSKParams(sbyte4 connectionInstance,
                                       ubyte *pIdentityPSK, ubyte4 identityLengthPSK,
                                       ubyte **ppPsk, ubyte4 *pPskLen, intBoolean *pFreeMemory)
{
    MSTATUS status = OK;

    sbyte4 cmpRes = 0;

    if (ppPsk == NULL)
        return -1;

    if (TRUE == ssls_useExternalPsk)
    {
        if (identityLengthPSK != externalPsk.pskTLS13IdentityLength)
        {
            goto exit;
        }

        DIGI_MEMCMP(pIdentityPSK, externalPsk.pskTLS13Identity, identityLengthPSK, &cmpRes);
        if (0 == cmpRes)
        {
            status = SSL_serializePSK(&externalPsk, ppPsk, pPskLen);
            if (OK != status)
            {
                goto exit;
            }
        }

        *pFreeMemory = TRUE;
    }
    else
    {
        DIGI_MEMCMP(pIdentityPSK, g_pPSKIdentity, identityLengthPSK, &cmpRes);
        if (0 == cmpRes)
        {
            *ppPsk = g_pPSK;
            *pPskLen = g_pPSKLen;
        }

        *pFreeMemory = FALSE;
    }

exit:
    return status;
}

static sbyte4
SSL_LOOPBACK2_EXAMPLE_funcPtrGetHintPSK(sbyte4 connectionInstance,
                                        ubyte hintPSK[SSL_PSK_SERVER_IDENTITY_LENGTH],
                                        ubyte4 *pRetHintLength)
{
    MSTATUS status = OK;
    MOC_UNUSED(connectionInstance);

    /* this is a server side callback */

    /* this callback is optional, send back a hint for which psk the server would prefer to use */
    /* no registered callback or just returning zero is fine, if you do not want to send a hint */
#if 0
    (void) DIGI_MEMCPY(hintPSK, "Initial PSK", strlen("Initial PSK"));
    *pRetHintLength = strlen("Initial PSK");
#endif
    if (OK > (status = DIGI_MEMSET((ubyte*)hintPSK, 0x00, SSL_PSK_SERVER_IDENTITY_LENGTH)))
    {
        goto exit;
    }

    if (OK > (status = DIGI_MEMCPY((ubyte*)hintPSK, g_pPSKIdentity, g_pPSKIdentityLength)))
    {
        goto exit;
    }

    *pRetHintLength = g_pPSKIdentityLength;

exit:
    /* return a negative value, if you want the session to abort */
    return status;
}

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_TLS13_0RTT__)
static sbyte4 DTLS_EXAMPLE_getDTLS13EarlyData(sbyte4 connectionInstance, ubyte* pData, ubyte4 dataLen, dataState dataState)
{
    printf("Early data received is: ");
    for (int i = 0; i < dataLen; i++)
    {
        printf("%c", pData[i]);
    }
    printf("\n");
    return 0;
}
#endif /* __ENABLE_DIGICERT_TLS13_0RTT__ */
#endif /* __ENABLE_DIGICERT_TLS13_PSK__ */

static sbyte4
DTLS_EXAMPLE_sendPendingData(sbyte4 connectionInstance)
{
    sbyte4     status = 0;
    ubyte      *pSendBuffer = NULL;
    ubyte4     numBytes = MOC_UDP_BUFFER_SIZE;
    peerDescr *pPeerDescr;

    if (OK > (status = DTLS_getPeerDescr(connectionInstance, (const peerDescr**)&pPeerDescr)))
        goto exit;

    while (1)
    {
        numBytes = MOC_UDP_BUFFER_SIZE;

        if (0 > (status = DIGI_MALLOC((void **)&pSendBuffer, numBytes)))
        {
            myPrintError("DTLS_EXAMPLE_sendPendingData::status: memory allocation failure", status);
            status = ERR_MEM_ALLOC_FAIL;
            goto exit;
        }

        /* get buffer */
        status = DTLS_getSendBuffer(connectionInstance, pSendBuffer, &numBytes);

        if (OK > status || 0 >= numBytes)
            break;

        DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)"outgoing header:");
        DEBUG_HEXDUMP(DEBUG_DTLS_EXAMPLE, pSendBuffer, 5);
        /* actually sending the packet */
        if (OK > (status = UDP_sendTo(pPeerDescr->pUdpDescr, MOC_AND(pPeerDescr->peerAddr), pPeerDescr->peerPort, pSendBuffer, numBytes)))
            break;

        if (pSendBuffer)
        {
            DIGI_FREE((void **)&(pSendBuffer));
        }
    }

exit:
    if (ERR_SSL_NO_DATA_TO_SEND == status)
        status = OK;

    if (pSendBuffer)
    {
        DIGI_FREE((void **)&(pSendBuffer));
    }

    return status;
}

/*------------------------------------------------------------------*/

static sbyte4
DTLS_EXAMPLE_closeConnection(sbyte4 connectionInstance)
{
#ifdef __ENABLE_DIGICERT_SSL_ALERTS__
    /* make sure to send all pending data before we send the actual message */
    DTLS_EXAMPLE_sendPendingData(connectionInstance);

    /* send an alert before closing connection */
    DTLS_sendAlert(connectionInstance, SSL_ALERT_CLOSE_NOTIFY, SSLALERTLEVEL_WARNING);
    DTLS_EXAMPLE_sendPendingData(connectionInstance);
#endif

    myPrintIntNL("DTLS_EXAMPLE: DTLS_closeConnection() , connInst = ", connectionInstance);
    return DTLS_closeConnection(connectionInstance);
}

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_SSL_ALERTS__
static sbyte4
alertUpCall(sbyte4 connectionInstance, sbyte4 alertId, sbyte4 alertClass)
{
    DEBUG_PRINT(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE: alertUpCall(), ");
    DEBUG_PRINTSTR1INT1(DEBUG_DTLS_EXAMPLE, "alertClass ", alertClass);
    DEBUG_PRINTSTR1INT1(DEBUG_DTLS_EXAMPLE, ", alertId ", alertId);
    DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)"");

    /* do not close connection in the callback function */
    /* application will receive Alert message and must process */
    return 0;
}
#endif

#if defined(__ENABLE_DIGICERT_SSL_HEARTBEAT_RFC_6520__)
sbyte4 heartbeatCallback(sbyte4 connectionInstance, sbyte4 status, ubyte heartbeatType)
{
    MOC_UNUSED(connectionInstance);
    MOC_UNUSED(heartbeatType);

    return status;
}
#endif

#if !defined(__DISABLE_DIGICERT_SSL_CERTIFICATE_CALLBACK__) && defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__)
#if defined(__ENABLE_ALL_DEBUGGING__)
static void
PrintBytes( ubyte* buffer, sbyte4 len)
{
    sbyte4 i;

    for ( i = 0; i < len; ++i)
    {
        DEBUG_HEXBYTE(DEBUG_SSL_TRANSPORT, buffer[i]);
        DEBUG_PRINT(DEBUG_SSL_TRANSPORT, (sbyte*)" ");

        if ( i % 16 == 15)
        {
            DEBUG_PRINTNL(DEBUG_SSL_TRANSPORT, (sbyte*)"");
        }
    }

    DEBUG_PRINTNL(DEBUG_SSL_TRANSPORT, (sbyte*)"");
}
#endif /* __ENABLE_ALL_DEBUGGING__ */
static ubyte4 postHandshakeClientAuth = 0; /* used to process */
static MSTATUS SSL_EXAMPLE_getCertAndStatusCallback(sbyte4 connectionInstance,
                                                    struct certChain* pCertChain,
                                                    MSTATUS validationstatus)
{
    static ubyte4 timesCalled = 0;
#ifdef __ENABLE_ALL_DEBUGGING__
    int i;
    ubyte4 numOfCerts;
    CERTCHAIN_numberOfCertificates(pCertChain, &numOfCerts);
    printf("SSL_EXAMPLE_getCertAndStatusCallback. Peer certificate : \n");
    for(i = 0; i < numOfCerts; i++)
    {
        ubyte* certData;
        ubyte4 certLen;
        CERTCHAIN_getCertificate(pCertChain, i, (const ubyte**)&certData, &certLen);
        PrintBytes(certData, certLen);
        printf("\n");
    }

    printf("SSL_EXAMPLE_getCertAndStatusCallback. Peer certificate stack validation status = %d \n", validationstatus);
    printf("SSL_EXAMPLE_getCertAndStatusCallback. Connection Instance = %d \n", connectionInstance);
#endif /* __ENABLE_ALL_DEBUGGING__ */

    /* Our stack sends CertificateRequest twice if post auth is enabled.
     * Once during handshake and a second time when SSL_setCertAndStatusCallback
     * is called. We only care about second call. */
#if defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__)
    if (2 <= ++timesCalled)
    {
        postHandshakeClientAuth = 1;
    }
#endif
    return validationstatus;
}
#endif

#ifdef __ENABLE_DIGICERT_TAP__

/*------------------------------------------------------------------*/
void
setStringParameter(char** param, char* value)
{
    *param = MALLOC((DIGI_STRLEN((const sbyte *)value))+1);
        if (NULL == *param)
            return;
    (void) DIGI_MEMCPY(*param, value, DIGI_STRLEN((const sbyte *)value));
    (*param)[DIGI_STRLEN((const sbyte *)value)] = '\0';
}

static sbyte4
DTLS_EXAMPLE_getTapContext(TAP_Context **ppTapContext,
                          TAP_EntityCredentialList **ppTapEntityCred,
                          TAP_CredentialList **ppTapKeyCred,
                          void *pKey, TapOperation op, ubyte getContext)
{
    MSTATUS status = OK;
    TAP_ErrorContext *pErrContext = NULL;
    TAP_Module *pModule = NULL;

    if (pKey == NULL)
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }
    if (getContext)
    {
        if (dtls_s_ssls_TapProvider == TAP_PROVIDER_PKCS11)
        {
            int i = 0;
            for (i = 0; i < g_moduleList.numModules; i++)
            {
                /* moduleId:0 is for software */
                if (0 != g_moduleList.pModuleList[i].moduleId)
                {
                    pModule = &g_moduleList.pModuleList[i];
                    break;
                }
            }
        }
        else
        {
            pModule = &g_moduleList.pModuleList[0];
        }

        /* Initialize context on first module */
        status = TAP_initContext(pModule, g_pTapEntityCred,
                                    NULL, ppTapContext, pErrContext);
        if (OK != status)
        {
            printf("TAP_initContext : %d\n", status);
            goto exit;
        }

        *ppTapEntityCred = g_pTapEntityCred;
        *ppTapKeyCred    = g_pTapKeyCred;
    }
    else
    {
        /* Destroy the TAP context */
        if (OK > (status = TAP_uninitContext(ppTapContext, pErrContext)))
        {
            DEBUG_ERROR(DEBUG_SSL_EXAMPLE, (sbyte*)"DTLS_EXAMPLE: TAP_uninitContext failed with status: ", status);
        }
    }

exit:
    return status;
}

static MSTATUS
DTLS_EXAMPLE_TAPInit(ubyte *pTpm2ConfigFile,
                    TAP_EntityCredentialList **ppTapEntityCred,
                    TAP_CredentialList **ppTapKeyCred)
{
    MSTATUS status = OK;
    TAP_ConfigInfoList configInfoList = { 0, };
    TAP_ErrorContext *pErrContext = NULL;
    ubyte gotModuleList = FALSE;
    TAP_EntityCredentialList *pEntityCredentials = { 0 };
    TAP_CredentialList *pKeyCredentials = { 0 };
    TAP_Module *pModule = NULL;

    status = DIGI_CALLOC((void **)&(configInfoList.pConfig), 1, sizeof(TAP_ConfigInfo));
    if (OK != status)
    {
        printf("Failed to allocate memory, status = %d", status);
        goto exit;
    }

    status = TAP_readConfigFile(pTpm2ConfigFile, &configInfoList.pConfig[0].configInfo, 0);
    if (OK != status)
    {
        printf("Failed to read config file, status = %d", status);
        goto exit;
    }

    configInfoList.count = 1;
    configInfoList.pConfig[0].provider = dtls_s_ssls_TapProvider;

    status = TAP_init(&configInfoList, pErrContext);
    if (OK != status)
    {
        printf("TAP_init : %d", status);
        goto exit;
    }

    status = TAP_getModuleList(NULL, dtls_s_ssls_TapProvider, NULL,
                               &g_moduleList, pErrContext);
    if (OK != status)
    {
        printf("TAP_getModuleList : %d \n", status);
        goto exit;
    }
    gotModuleList = TRUE;
    if (0 == g_moduleList.numModules)
    {
        printf("No TPM2 modules found\n");
        goto exit;
    }

    if (dtls_s_ssls_TapProvider == TAP_PROVIDER_PKCS11)
    {
        int i = 0;
        for (i = 0; i < g_moduleList.numModules; i++)
        {
            /* moduleId:0 is for software */
            if (0 != g_moduleList.pModuleList[i].moduleId)
            {
                pModule = &g_moduleList.pModuleList[i];
                break;
            }
        }
    }
    else
    {
        pModule = &g_moduleList.pModuleList[0];
    }

    /* For local TAP, parse the config file and get the Entity Credentials */
    status = TAP_getModuleCredentials(pModule,
                                      pTpm2ConfigFile, 0,
                                      &pEntityCredentials,
                                      pErrContext);

    if (OK != status)
    {
        printf("Failed to get credentials from Credential configuration file, status = %d", status);
        goto exit;
    }

    *ppTapEntityCred = pEntityCredentials;
    *ppTapKeyCred    = pKeyCredentials;

exit:
    /* Free config info */
    if (NULL != configInfoList.pConfig)
    {
        status = TAP_UTILS_freeConfigInfoList(&configInfoList);
        if (OK != status)
            printf("TAP_UTILS_freeConfigInfoList : %d\n", status);
    }

    return status;

}
#endif /* __ENABLE_DIGICERT_TAP__ */

/*------------------------------------------------------------------*/

static sbyte4
DTLS_EXAMPLE_sendMessage(sbyte4 connectionInstance, sbyte *pBuffer, sbyte4 bufSize)
{
    sbyte4  status = 0;
    sbyte4  numBytesSent = 0;
    sbyte4  retBytesSent;

    /* make sure to send all pending data before we send the actual message */
    if (0 > (status = DTLS_EXAMPLE_sendPendingData(connectionInstance)))
        goto exit;

    while ((0 <= status) && (numBytesSent < bufSize))
    {
        if (0 > (status = DTLS_sendMessage(connectionInstance, numBytesSent + pBuffer, bufSize - numBytesSent, &retBytesSent)))
            return status;

        /* if status positive, contains number of bytes that are cached waiting to be sent */
        numBytesSent = numBytesSent + retBytesSent;

        /* you could do something much fancier here, but for example code */
        /* purposes we're going to patiently flush out any data pending in the */
        /* DTLS output cache until all pending data is sent to the client */
        if (0 > (status = DTLS_EXAMPLE_sendPendingData(connectionInstance)))
            goto exit;
    }

exit:
    return status;
}

/*------------------------------------------------------------------*/

static void
DTLS_EXAMPLE_sendError(sbyte4 connectionInstance, sbyte* errStr)
{
    sbyte reply[1024];
    sbyte4  ret;

    DEBUG_PRINT3(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE: Sending error back: ", errStr, (sbyte*)"");

    sprintf( (char*)reply, "HTTP/1.0 %s\r\n\r\n", errStr);

    ret = DTLS_EXAMPLE_sendMessage(connectionInstance, reply, DIGI_STRLEN((const sbyte *)reply));

    if (0 > ret)
    {
		myPrintError("DTLS_EXAMPLE: DTLS_EXAMPLE_sendMessage return error: ", ret);
    }
}

/*------------------------------------------------------------------*/

static void
DTLS_EXAMPLE_sendPseudoFile(sbyte4 connectionInstance, sbyte* fileName, sbyte* httpVer)
{
    sbyte body[1024];
    sbyte reply[1100];
    sbyte4  ret;
    MOC_UNUSED(httpVer);

    DEBUG_PRINT3(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE: TestSendPseudoFile ", fileName, (sbyte*)" back");

    sprintf((char*)body, "<html><head><title>TestSendPseudoFile</title></head>"
                    "<body>This is the content of the file %s</body></html>",
                    fileName);

    sprintf( (char*)reply,
        "HTTP/1.0 200 0\r\nContent-type: text/html\r\nContent-length: %d\r\n\r\n%s\r\n\r\n",
        DIGI_STRLEN(body), body);

    ret = DTLS_EXAMPLE_sendMessage(connectionInstance, reply, DIGI_STRLEN((const sbyte *)reply));

    if (0 > ret)
    {
		myPrintError("DTLS_EXAMPLE: DTLS_EXAMPLE_sendMessage return error:", ret);
    }
}


/*------------------------------------------------------------------*/

static void
DTLS_EXAMPLE_sendGoodBye(sbyte4 connectionInstance, sbyte* httpVer)
{
    sbyte   body[1024];
    sbyte   reply[1100];
    sbyte4  ret;
    MOC_UNUSED(httpVer);

    DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE_sendPseudoFile: Send good bye");

    sprintf((char*)body, "<html><head><title>Good Bye!</title></head>"
                    "<body>Good Bye!</body></html>");

    sprintf((char*)reply,
        "HTTP/1.0 200 0\r\nContent-type: text/html\r\nContent-length: %d\r\n\r\n%s\r\n\r\n",
        DIGI_STRLEN(body), body);

    ret = DTLS_EXAMPLE_sendMessage(connectionInstance, reply, DIGI_STRLEN((const sbyte *)reply));

    if (0 > ret)
    {
		myPrintError("DTLS_EXAMPLE_sendPseudoFile: DTLS_EXAMPLE_sendMessage return error: ", ret);
    }
}

/*------------------------------------------------------------------*/

static void
DTLS_EXAMPLE_sendBigResponseA(sbyte4 connectionInstance, sbyte* fileName, sbyte* httpVer)
{
    sbyte4  size = LINE_SIZE * 1;
    sbyte   reply[500];
    sbyte   line[LINE_SIZE];
    sbyte4  j;
    sbyte4  ret;

    MOC_UNUSED(httpVer);

    switch (fileName[2])
    {
        case 'a': size =    10 * LINE_SIZE;  break;
        case 'b': size =   100 * LINE_SIZE;  break;
        case 'c': size =   500 * LINE_SIZE;  break;
        case 'd': size =  1000 * LINE_SIZE;  break;
        case 'e': size =  2000 * LINE_SIZE;  break;
        case 'f': size =  5000 * LINE_SIZE;  break;
        case 'g': size = 10000 * LINE_SIZE;  break;
    }

    for (j = 0; j < LINE_SIZE; j++)
        line[j] = '.'; /*'0' + j % 10;*/

    for (j = 0; j < LINE_SIZE; j += 100)
        line[j] = '|'; /*'0' + j % 10;*/

    line[0]   = '<';
    line[1]   = 'h';
    line[2]   = 't';
    line[3]   = 'm';
    line[4]   = 'l';
    line[5]   = '>';

    line[996]   = '<';
    line[997]   = 'b';
    line[998]   = 'r';
    line[999]   = '>';

    DEBUG_PRINT3(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE: Sending response ", fileName, (sbyte*)" back");
    sprintf((char*)reply, "HTTP/1.0 200 0\r\nContent-type: text/html\r\nContent-length: %d\r\n\r\n", size);

    for (j = 0; j < size / LINE_SIZE; j++)
    {
        ubyte4 bs;
        sbyte buf[40];
        sprintf((char*)buf, "%d_bytes_", (j+1) * LINE_SIZE);

        for (bs = 0; bs < DIGI_STRLEN((const sbyte *)buf); bs++)
            line[6 + bs] = buf[bs];

        ret = DTLS_EXAMPLE_sendMessage(connectionInstance, line, LINE_SIZE);

        if (0 > ret)
        {
    		myPrintError("DTLS_EXAMPLE: DTLS_EXAMPLE_sendMessage return error: ", ret);
        }

        if (0 > ret)
            return;
    }

    sprintf( (char*)reply, "\r\n\r\n");

    ret = DTLS_EXAMPLE_sendMessage(connectionInstance, reply, DIGI_STRLEN((const sbyte *)reply));

    if (0 > ret)
    {
		myPrintError("DTLS_EXAMPLE: DTLS_EXAMPLE_sendMessage return error: ", ret);
    }
}

/*------------------------------------------------------------------*/

static void
DTLS_EXAMPLE_sendBigResponseB(sbyte4 connectionInstance, sbyte* fileName, sbyte* httpVer)
{
    sbyte4  size        = 100000;
    sbyte*  reply      = malloc(size);
    sbyte*  body       = malloc(size);
    sbyte4  j;
    sbyte4  body_len;
    sbyte4  ret;
    MOC_UNUSED(httpVer);

    sprintf((char*)body, "<html><head><title>SSL TestSendBigResponse</title></head>"
                "<body>SSL TestSendBigResponse %s<br><pre>",
                fileName);

    while (size - 2000 > (body_len = DIGI_STRLEN((const sbyte *)body)))
    {
        sprintf((char*)body, "%s|<--- body length %d    ", body, body_len);
        for (j = 0; j < 30; j++)
            sprintf((char*)body, "%s@@@@@@@@@@@@@@@@@@@ %d ", body, (body_len = DIGI_STRLEN((const sbyte *)body)));
        sprintf((char*)body, "%s\n", body);
    }

    sprintf((char*)body, "%s</body></html>", body);

    DEBUG_PRINT3(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE: Sending file ", fileName, (sbyte*)" back");

    sprintf( (char*)reply,
        "HTTP/1.0 200 0\r\nContent-type: text/html\r\nContent-length: %d\r\n\r\n%s\r\n\r\n",
        DIGI_STRLEN(body), body);

    ret = DTLS_EXAMPLE_sendMessage(connectionInstance, reply, DIGI_STRLEN((const sbyte *)reply));

    if (0 > ret)
    {
		myPrintError("DTLS_EXAMPLE: DTLS_EXAMPLE_sendMessage return error: ", ret);
    }

    free(body);
    free(reply);
}

/*------------------------------------------------------------------*/

static void
DTLS_EXAMPLE_sendBigResponseC(sbyte4 connectionInstance, sbyte* fileName, sbyte* httpVer)
{
    static sbyte4  size  = 0;
    static sbyte*  reply = NULL;
    static sbyte*  body  = NULL;
    sbyte4  j;
    sbyte4  body_len;
    sbyte4  ret;
    MOC_UNUSED(httpVer);

    if (0 == size)
    {
        size  = 100000;
        reply = MALLOC(size);
        body  = MALLOC(size);

        DEBUG_PRINT3(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE_sendBigResponseC: Sending file ", fileName, (sbyte*)" back");

        sprintf((char*)body, "<html><head><title>SSL TestSendBigResponse</title></head>"
                    "<body>SSL TestSendBigResponse %s<br><pre>",
                    fileName);

        while (size - 2000 > (body_len = DIGI_STRLEN((const sbyte *)body)))
        {
            sprintf((char*)body, "%s|<--- body length %d    ", body, body_len);
            for (j = 0; j < 30; j++)
                sprintf((char*)body, "%s@@@@@@@@@@@@@@@@@@@ %d ", body, (body_len = DIGI_STRLEN((const sbyte *)body)));
            sprintf((char*)body, "%s\n", body);
        }

        sprintf((char*)body, "%s</body></html>", body);

        sprintf( (char*)reply,
            "HTTP/1.0 200 OK\r\nContent-type: text/html\r\nContent-length: %d\r\n\r\n%s\r\n\r\n",
            DIGI_STRLEN(body), body);

        DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE_sendBigResponseC: calling SSL_send()");
        size = DIGI_STRLEN(reply);
    }

#if 0
    for (j = 0; j < 10000; j++)
    {
        if (0 > (ret = SSL_EXAMPLE_sendMessage(connectionInstance, reply, size)))
            break;
    }
#else
    for (j = 0; j < 125000; j++)
    {
        if (0 > (ret = DTLS_EXAMPLE_sendMessage(connectionInstance, reply, 8000)))
            break;
    }
#endif

    DEBUG_ERROR(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE_sendBigResponseC: DTLS_EXAMPLE_sendMessage() return status = ", ret);

} /* DTLS_EXAMPLE_sendBigResponseC */

/*------------------------------------------------------------------*/

static sbyte4
DTLS_EXAMPLE_processRequest(sbyte4 connectionInstance, sbyte* lpBuf)
{
    sbyte szSeps[] = " \n";
    sbyte *cpToken, *fileName, *httpVer;
    sbyte4 status = 0;

    cpToken = (sbyte*)strtok( (char*)lpBuf, (char*)szSeps);
    if (0 != strcmp((const char*)cpToken, "GET") && 0 != strcmp((const char*)cpToken, "get"))
    {
        /* Send "not implemented" error */
        DTLS_EXAMPLE_sendError(connectionInstance, (sbyte*)"501 Not Implemented");
        goto exit;
    }

    /* Get the file name */
    fileName = (sbyte*)strtok(NULL, (const char*)szSeps);
    if (fileName == NULL)
    {
        /* Send "bad request" error */
        DTLS_EXAMPLE_sendError(connectionInstance, (sbyte*)"400 Bad Request");
        goto exit;
    }

    httpVer = (sbyte*)strtok(NULL, (const char*)szSeps);
    if (httpVer == NULL)
    {
        /* Send "bad request" error */
        DTLS_EXAMPLE_sendError(connectionInstance, (sbyte*)"400 Bad Request");
        goto exit;
    }

    switch (fileName[1])
    {
        case 'a':
            DTLS_EXAMPLE_sendBigResponseA(connectionInstance, fileName, httpVer);
            break;
        case 'b':
            DTLS_EXAMPLE_sendBigResponseB(connectionInstance, fileName, httpVer);
            break;
        case 'c':
            DTLS_EXAMPLE_sendBigResponseC(connectionInstance, fileName, httpVer);
            break;
        case 'q':
            DTLS_EXAMPLE_sendGoodBye(connectionInstance, httpVer);
            status = 'q';
            break;
        default:
            DTLS_EXAMPLE_sendPseudoFile(connectionInstance, fileName, httpVer);
            break;
    }

exit:
    return status;
}

/*------------------------------------------------------------------*/
#ifndef __DISABLE_DIGICERT_ALPN_CALLBACK__
static ubyte* protocols[] = { (ubyte *) "super_secret_256", (ubyte *) "http/1.1" };
static sbyte4 SSL_EXAMPLE_ALPNCallback(sbyte4 connectionInstance,
                                    ubyte** out[],
                                    sbyte4* outlen,
                                    ubyte* in,
                                    sbyte4 inlen)
{
    MSTATUS status = OK;

    printf("Inside SSL_EXAMPLE_ALPNCallback\n");

    *outlen = 2;
    *out = (ubyte**)protocols;

    return status;
}
#endif

/*------------------------------------------------------------------*/

static sbyte4 dtls_bufIndex;
static sbyte* pDtlsBuffer = NULL;
#define DTLS_BUFFER_LEN 1500

static void
dtls_receiveUpCall(sbyte4 connectionInstance, ubyte *pData, ubyte4 dataLen)
{
    MOC_UNUSED(connectionInstance);

    /* this is a really dumb down example, but still a good proof of concept */
    if (0 < dataLen)
    {
    	DIGI_MEMCPY(pDtlsBuffer + dtls_bufIndex, pData, dataLen);
    	dtls_bufIndex += dataLen;
    }
}

/*------------------------------------------------------------------*/

static intBoolean isConnected = FALSE;
static sbyte4
DTLS_EXAMPLE_startFakeServer(ubyte2 portNo)
{
    sbyte4     status = 0;
    sbyte4     connectionInstance = ERR_SSL_BAD_ID;
    void      *pUdpDescr;
    peerDescr *pRetPeerDescr;
    ubyte4     cookie;
    ubyte      *pSendBuffer = NULL;
    ubyte4     numBytes = MOC_UDP_BUFFER_SIZE;
    ubyte      *pBuffer = NULL;
    ubyte4     mBufSize = MOC_UDP_BUFFER_SIZE;
    sbyte4     cmpRes = -1;
#ifndef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__
    ubyte4     sessionFlags = 0;
#endif
    ubyte4     ackMsgCount = 0;

    MOC_IP_ADDRESS_S  srcAddr;
    MOC_IP_ADDRESS_S  peerAddr;
#ifdef __ENABLE_DIGICERT_IPV6__
    static MOC_IP_ADDRESS_S  m_addr6Loopback;

    m_addr6Loopback.family=M_AF_INET;
    m_addr6Loopback.uin.addr6[0]=0;
    m_addr6Loopback.uin.addr6[1]=0;
    m_addr6Loopback.uin.addr6[2]=0;
    m_addr6Loopback.uin.addr6[3]=0;
    MIP_CONVERT_NBO(&m_addr6Loopback);
#endif

    if (OK > (status = TIMER_createTimer((void*)receiveTimerCallbackFunc, (ubyte**)&receiveTimer)))
        goto exit;

#ifdef __ENABLE_DIGICERT_IPV6__
    if (OK > (status = UDP_simpleBind(&pUdpDescr, &m_addr6Loopback, portNo, TRUE)))
#else
    if (OK > (status = UDP_simpleBind(&pUdpDescr, MOC_UDP_ANY_ADDR, portNo, TRUE)))
#endif
    {
        DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE: Could not create listen socket");
        goto exit;
    }

    if (OK > (status = UDP_getSrcPortAddr(pUdpDescr, &portNo, &srcAddr)))
    {
        goto exit;
    }

#if defined(WIN32)
    SetConsoleCtrlHandler( HandlerRoutine, TRUE);
#endif

    DEBUG_ERROR(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE: Server listening on port ", portNo);
    DIGICERT_log(MOCANA_SSL, LS_INFO, (sbyte*)"DTLS server listening for clients");

    if (0 > (status = DIGI_MALLOC((void **)&pSendBuffer, numBytes)))
    {
        myPrintError("DTLS_EXAMPLE_startFakeServer::status: memory allocation failure", status);
        status = ERR_MEM_ALLOC_FAIL;
        goto exit;
    }

    if (0 > (status = DIGI_MALLOC((void **)&pBuffer, mBufSize)))
    {
        myPrintError("DTLS_EXAMPLE_startFakeServer::status: memory allocation failure", status);
        status = ERR_MEM_ALLOC_FAIL;
        goto exit;
    }

    /* Loop forever accepting connections */
    while ('q' != status)
    {
        ubyte2      peerPort=0;
        sbyte4      ret;
        ubyte      *pRecvBuffer;
        ubyte4      retProtocol;
        ubyte      *pLeft;
        ubyte4      leftLen;
        byteBoolean found = FALSE;

        connectionInstance = ERR_SSL_BAD_ID;

        /* receive a packet */
        if (OK > (status = UDP_recvFrom(pUdpDescr, &peerAddr, &peerPort, pBuffer, mBufSize, (ubyte4 *)&ret)))
        {
    		myPrintError("UDP_recvFrom::status: ", status);
        	goto send;
        }

        if ((TRUE == isBreakSignalRequest) || (status < 0))
        {
    		myPrintError("DTLS_EXAMPLE_startFakeServer::accept failed or quit was received::status: ", status);
        	goto exit;
        }

        if (ret == 0)
        {
        	/* this is OK, wait for the next round */
        	goto send;
        }

        DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)"incoming header:");
        DEBUG_HEXDUMP(DEBUG_DTLS_EXAMPLE, pBuffer, 5);

        /* find connectionInstance */
        connectionInstance = DTLS_getConnectionInstance(MOC_AND(srcAddr), portNo, MOC_AND(peerAddr), peerPort);
        if (connectionInstance == ERR_DTLS_CONNECT_TIMED_WAIT)
        {
        	/* connection in timedWait state; the received packet is outdated and needs to be discarded. */
    		myPrintError("DTLS_EXAMPLE: CONNECTION in Timed wait state , connInstance =", connectionInstance);
        	goto send;
        }
        else if (connectionInstance == ERR_SSL_BAD_ID)
        {
        	/*
        	 * process clientHello:
        	 * if right cookie provided, establish connectionInstance
        	 * otherwise, return helloVerifyRequest
             */
            numBytes = MOC_UDP_BUFFER_SIZE;

            if (OK == (status = DTLS_verifyClientHelloCookie(MOC_AND(peerAddr), pBuffer, ret, pSendBuffer, &numBytes)))
            {
                peerDescr myPeerDescr;

                myPeerDescr.pUdpDescr = pUdpDescr;
                myPeerDescr.srcAddr   = srcAddr;
                myPeerDescr.srcPort   = portNo;
                myPeerDescr.peerAddr  = peerAddr;
                myPeerDescr.peerPort  = peerPort;

                /* create a connectionInstance */
                isConnected = FALSE;
                if (OK > (connectionInstance = DTLS_acceptConnection(&myPeerDescr, pSslCertStore)))
                {
                    continue; /* continue with existing connections even when max connection reached */
                }
                myPrintIntNL("DTLS_EXAMPLE: DTLS_acceptConnection() , connInstance = ", connectionInstance);

#if ((defined(__ENABLE_DIGICERT_TLS13__)) && (defined(__ENABLE_DIGICERT_TLS13_PSK__)) && (defined(__ENABLE_DIGICERT_TLS13_0RTT__)))
                if (dtls_s_maxEarlyDataSize > 0 )
                {
                    if (OK > (status = DTLS_setMaxEarlyDataSize(connectionInstance, dtls_s_maxEarlyDataSize)))
                    {
                        myPrintError("DTLS_EXAMPLE_startFakeServer: DTLS_setMaxEarlyDataSize failed::status ", status);
                    }

                    if (OK > (status = DTLS_setReceiveApplicationDataCallback(DTLS_EXAMPLE_getDTLS13EarlyData)))
                    {
                        myPrintError("DTLS_EXAMPLE_startFakeServer: DTLS_setReceiveApplicationDataCallback failed::status ", status);
                    }
                }
                
                /* TODO in this and ssl_example, add this as a command line, or set it to something > 0 directly */
                if (dtls_s_recvEarlyDataSize > 0 )
                {
                    if (OK > (status = DTLS_setRecvEarlyDataSize(connectionInstance, dtls_s_recvEarlyDataSize)))
                    {
                        myPrintError("DTLS_EXAMPLE_startFakeServer: DTLS_setRecvEarlyDataSize failed::status ", status);
                    }
                }
#endif

#ifndef __DISABLE_DIGICERT_ALPN_CALLBACK__
                if (OK > (status = SSL_setAlpnCallback(connectionInstance, SSL_EXAMPLE_ALPNCallback)))
                {
                    myPrintError("DTLS_EXAMPLE_startFakeServer::status: SSL_EXAMPLE_ALPNCallback failed", status);
                    goto exit;
                }
#endif

#ifndef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__
        DTLS_getSessionFlags(connectionInstance, &sessionFlags);
 if (OK > (status = DTLS_setSessionFlags(connectionInstance, SSL_FLAG_NO_MUTUAL_AUTH_REQUEST | sessionFlags)))
    {
        myPrintError("startHttpsThread: DTLS_EXAMPLE_setSession failed::status ", status);
        DTLS_closeConnection(connectionInstance);
        goto exit;
    }
#endif

#if !defined(__DISABLE_DIGICERT_SSL_CERTIFICATE_CALLBACK__) && defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__)
                if(OK > (status = SSL_setCertAndStatusCallback(connectionInstance,
                        SSL_EXAMPLE_getCertAndStatusCallback)))
                {
                    myPrintError("startHttpsThread: SSL_EXAMPLE_getCertAndStatusCallback failed::status ", status);
                }
#endif

#if defined(__ENABLE_DIGICERT_SSL_HEARTBEAT_RFC_6520__)
                {
                    ubyte value = peerAllowedToSend;
                    status = SSL_enableHeartbeatSupport(connectionInstance, value, heartbeatCallback);
                }
#endif
#if defined(__ENABLE_DIGICERT_EXTENDED_MASTERSECRET_RFC7627__)
                {
                    ubyte4 value = 1;
                    SSL_ioctl(connectionInstance, SSL_SET_USE_EXTENDED_MASTERSECRET, (void *)((uintptr)value));
                }
#endif
#if defined(__ENABLE_DIGICERT_TLS13__)
                {
                    ubyte4 value = 1;
                    SSL_ioctl(connectionInstance, SSL_ENABLE_TLS13_SESSION_TICKETS, (void *)((uintptr)value));
                }
#endif
                {
                    ubyte4 value = 8; /* set nonce length of new session tickets */
                    SSL_ioctl(connectionInstance, SSL_SET_SESSION_TICKET_NONCE_LEN, (void *)((uintptr)value));
                }

                /*
                 * Since DTLS_verifyClientHelloCookie() is not associated with connectionInstance,
                 * we need to acknowledge the stack that client hello cookie is received and verified.
                 * This will make sure subsequent handshake sequence numbers are set correctly.
                 */
                if (OK > DTLS_ioctl( connectionInstance, DTLS_SET_HELLO_VERIFIED, (void *)1))
                {
#if defined(__ENABLE_DIGICERT_EXAMPLE_INTEROP_TEST__)
                       ret = DTLS_EXAMPLE_closeConnection(connectionInstance);
                       TIMER_unTimer((void *)&connectionInstance, receiveTimer);
                       continue;
#else
                       goto exit;
#endif
                }

                /* reset fake state */
                dtls_bufIndex = 0;
                DIGI_MEMSET((ubyte *)pDtlsBuffer, 0x00, DTLS_BUFFER_LEN);

                /* receive will process the client hello */
            }
            else if (numBytes > 0 && status == ERR_DTLS_BAD_HELLO_COOKIE)
            {
                /* send helloVerifyRequest */
                if (OK > (status = UDP_sendTo(pUdpDescr, MOC_AND(peerAddr), peerPort, pSendBuffer, numBytes)))
                    continue;

                goto send;
            }
            else /* status == ERR_SSL_PROTOCOL_RECEIVE_RECORD */
            {
                /* discard packet */
        		myPrintError("DTLS_EXAMPLE: DTLS_verifyClientHelloCookie() status=: ", status);
#if defined(__ENABLE_DIGICERT_EXAMPLE_INTEROP_TEST__)
               ret = DTLS_EXAMPLE_closeConnection(connectionInstance);
               TIMER_unTimer((void *)&connectionInstance, receiveTimer);
               continue;
#else
               goto send;
#endif
            }
        }

        /* the packet belongs to a connectionInstance, so process it */
        if (OK > (status = DTLS_recvMessage(connectionInstance, pBuffer, ret, &pLeft, &leftLen)))
        {
#if defined(__ENABLE_DIGICERT_EXAMPLE_INTEROP_TEST__)
               ret = DTLS_EXAMPLE_closeConnection(connectionInstance);
               TIMER_unTimer((void *)&connectionInstance, receiveTimer);
               continue;
#elif defined(__ENABLE_ERR_SSL_NO_CIPHER_MATCH__)
               if (status == ERR_SSL_NO_CIPHER_MATCH)
               {
                   DTLS_EXAMPLE_closeConnection(connectionInstance);
                   TIMER_unTimer((void *)&connectionInstance, receiveTimer);
                   continue;
               }
               goto exit;
#else
               goto exit;
#endif
        }

        if (OK > (status = DTLS_getRecvBuffer(connectionInstance, &pRecvBuffer, &numBytes, &retProtocol)))
            break;

        if (retProtocol == 23) /* SSL_APPLICATION_DATA */
        {
#ifdef __ENABLE_DIGICERT_SSL_REHANDSHAKE__
            /* rehandshake */
            /*
            DTLS_initiateRehandshake(connectionInstance);
            goto send;
            */
#endif

            DEBUG_HEXDUMP(DEBUG_DTLS_EXAMPLE, pRecvBuffer, numBytes);
            dtls_receiveUpCall(connectionInstance, pRecvBuffer, numBytes);

            if (!isConnected)
            {
                /* if we got application data during handshake, it is early data. clear it.*/
                dtls_bufIndex = 0;
                DIGI_MEMSET((ubyte *)pDtlsBuffer, 0x00, DTLS_BUFFER_LEN);
            }

            /* send back the same data */
            found = (dtls_bufIndex >= 3) && ((0 == strncmp("GET", (const char*)pDtlsBuffer, 3)) || (0 == strncmp("get", (const char*)pDtlsBuffer, 3)));
            if (!found)
            {
#if (defined(__ENABLE_DIGICERT_TLS13__))
                if (0 == dtls_s_key_update && TRUE == isConnected)
                {
                    ret = DTLS_EXAMPLE_sendMessage(connectionInstance, pDtlsBuffer, dtls_bufIndex);
                    if (0 > ret)
                    {
                        myPrintError("DTLS_EXAMPLE: DTLS_EXAMPLE_sendMessage return error: ", ret);
                    }
                }
#endif

                if (dtls_bufIndex == strlen("resuming wolfssl!") && 0 == strcmp("resuming wolfssl!", (const char*)pDtlsBuffer))
                {
                    goto exit;
                }
                dtls_bufIndex = 0;
                DIGI_MEMSET((ubyte *)pDtlsBuffer, 0x00, DTLS_BUFFER_LEN);
            }
            else
            {
                found = (dtls_bufIndex > 4) && (0 == strcmp("\r\n\r\n", (const char*)pDtlsBuffer + dtls_bufIndex - 4));
                if (found)
                {
                    DEBUG_PRINT3(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE: Request =\n", (sbyte*)CRLF, pDtlsBuffer);

                    status = DTLS_EXAMPLE_processRequest(connectionInstance, pDtlsBuffer);

                    int force_exit = (dtls_bufIndex > 4) && (0 == DIGI_STRCMP((const sbyte *)"quit", (const sbyte *)pDtlsBuffer + dtls_bufIndex - 17));
                    if(force_exit)
                    {
    #if defined(__ENABLE_DIGICERT_EXAMPLE_INTEROP_TEST__)
                    ret = DTLS_EXAMPLE_closeConnection(connectionInstance);
                    TIMER_unTimer((void *)&connectionInstance, receiveTimer);
                    continue;
    #else
                    goto exit;
    #endif
                    }

                    /* If server is initiating the heartbeat exchange message,
                    * comment out the following lines of reset code;
                    * These lines close the connection after application data is received;
                    * We have to wait for heartbeat message response
                    */
                    /* reset fake state */
                    dtls_bufIndex = 0;
                    DIGI_MEMSET((ubyte *)pDtlsBuffer, 0x00, DTLS_BUFFER_LEN);

                    ret = DTLS_EXAMPLE_closeConnection(connectionInstance);

                    TIMER_unTimer((void *)&connectionInstance, receiveTimer);

                    if (0 > ret)
                    {
                        myPrintError("DTLS_EXAMPLE_closeConnection::ret: ", ret);
                    }
                    goto send;
                }
            }
        }
        else if (retProtocol == 21) /* SSL_ALERT */
        {
            /*  RFC 8446, Section 6.
             *  struct {
             *      AlertLevel level;
             *      AlertDescription description;
             *  } Alert
             *
             * close_notify has alert level of 1, and description value of 0
             */
            if (numBytes == 2 && pRecvBuffer[0] == 0x01 && pRecvBuffer[1] == 0x00)
            {
                ret = DTLS_EXAMPLE_closeConnection(connectionInstance);
                TIMER_unTimer((void *)&connectionInstance, receiveTimer);
                if (0 > ret)
                {
                    myPrintError("DTLS_EXAMPLE::status ", ret);
                }

                /* when we are doing multiple connections, i.e resumption flow we do not want to do this */
                if (!dtls_s_resumption)
                    goto exit;
            }
        }
        else if (retProtocol == 26)
        {
            /* if we received an ACK message, we know we updated keys
             * we can send a message with new keys */
            /* first ACK message is for NewSessionTicket.
             * second ACK message is for key update message,
             */
            ackMsgCount++;
#if defined(__ENABLE_DIGICERT_TLS13__)
            if (1 == ackMsgCount && 1 == dtls_s_key_update && TRUE == isConnected)
            {
                ret = DTLS_sendKeyUpdateRequest(connectionInstance, 1);
                if (0 > ret)
                {
                    myPrintError("DTLS_EXAMPLE: DTLS_sendKeyUpdateRequest return error: ", ret);
                }
            }
            else
#if defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__)
            if (1 == ackMsgCount && 1 == dtls_s_post_auth && TRUE == isConnected)
            {
                if (OK > (status = SSL_sendPosthandshakeAuthCertificateRequest(connectionInstance)))
                {
                    goto exit;
                }
            }
            else
#endif
#endif /* __ENABLE_DIGICERT_TLS13__ */
            if(ackMsgCount >= 2 && TRUE == isConnected)
            {
                ret = DTLS_EXAMPLE_sendMessage(connectionInstance, "stop", 4);
                if (0 > ret)
                {
                    myPrintError("DTLS_EXAMPLE: DTLS_EXAMPLE_sendMessage return error: ", ret);
                    goto exit;
                }
            }
        }
        else if (retProtocol == 22)
        {
#if defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__)
            if (1 <= postHandshakeClientAuth && 1 == dtls_s_post_auth)
            {
                ret = DTLS_EXAMPLE_sendMessage(connectionInstance, "glad we finished", strlen("glad we finished"));
                if (0 > ret)
                {
                    myPrintError("DTLS_EXAMPLE: DTLS_EXAMPLE_sendMessage return error: ", ret);
                }
            }
#endif
        }


send:
        /* iterate through all the open connections for data to send */
        cookie = 0;

        while (OK <= (status = DTLS_getNextConnectionInstance(&cookie, &connectionInstance, (const peerDescr**)&pRetPeerDescr)))
        {
            if (OK > (status = DTLS_checkHandshakeTimer(connectionInstance)))
            {
#if defined(__ENABLE_DIGICERT_EXAMPLE_INTEROP_TEST__)
               ret = DTLS_EXAMPLE_closeConnection(connectionInstance);
               TIMER_unTimer((void *)&connectionInstance, receiveTimer);
               continue;
#else
               goto exit;
#endif
            }

            if (OK > (status = DTLS_EXAMPLE_sendPendingData(connectionInstance)))
            {
                /* peer has already closed connection? */
                /* remove timer for this connectionInstance, since we are closing it */
                DTLS_EXAMPLE_closeConnection(connectionInstance);
                TIMER_unTimer((void *)&connectionInstance, receiveTimer);
                continue;
            }
        }

        DTLS_EXAMPLE_waitForData(pUdpDescr, DTLS_EXAMPLE_POLL_TIMEOUT_MS);

        /* check receive timers for all the connections, close timed out connections */
        if (OK > (status = TIMER_checkTimer(receiveTimer)))
        {
#if defined(__ENABLE_DIGICERT_EXAMPLE_INTEROP_TEST__)
           ret = DTLS_EXAMPLE_closeConnection(connectionInstance);
           TIMER_unTimer((void *)&connectionInstance, receiveTimer);
           continue;
#else
           goto exit;
#endif
        }
    }

exit:
    /* iterate through all the open connections and close them */
    cookie = 0;

    if (OK > status)
    {
#ifdef __ENABLE_DIGICERT_SSL_ALERTS__
            {
                /* example code for sending alerts on error/close */
                sbyte4  alertId;
                sbyte4  alertClass;

                if (0 <= SSL_lookupAlert(connectionInstance, status, &alertId, &alertClass))
                {
                    status = SSL_sendAlert(connectionInstance, alertId, alertClass);
                }
            }
#endif
    }

    while (OK <= (status = DTLS_getNextConnectionInstance(&cookie, &connectionInstance, (const peerDescr**)&pRetPeerDescr)))
    {
        DTLS_EXAMPLE_closeConnection(connectionInstance);
        TIMER_unTimer((void *)&connectionInstance, receiveTimer);
    }

    if (NULL != receiveTimer)
    {
        TIMER_destroyTimerEx(receiveTimer, NULL);
    }

    UDP_unbind(&pUdpDescr);

    if (pSendBuffer)
    {
        DIGI_FREE((void **)&(pSendBuffer));
    }

    if (pBuffer)
    {
        DIGI_FREE((void **)&(pBuffer));
    }

    return status;
}

/*------------------------------------------------------------------*/

static sbyte4
dtls_openStateUpcall(sbyte4 connectionInstance, sbyte4 isRehandshake)
{
    isConnected = TRUE;
	myPrintIntNL("dtls_openStateUpcall: secure connection established! connectionInstance = ", connectionInstance);
#if defined(__xENABLE_DIGICERT_SSL_HEARTBEAT_RFC_6520__)
    /* Enable this flag correctly if server is initiating the heartbeat exchange message */
    MSTATUS status = OK;
    status = SSL_sendHeartbeatMessage(connectionInstance);
    if (0 > (status = DTLS_EXAMPLE_sendPendingData(connectionInstance)))
        return status;
#endif
    return OK;
}

/*------------------------------------------------------------------*/

static MSTATUS
receiveTimerCallbackFunc(void *s, ubyte* type)
{
    MSTATUS status = OK;
    sbyte4 connectionInstance = (sbyte4)((uintptr)s);

	myPrintIntNL("DTLS_EXAMPLE: receiveTimerCallbackFunc(), connInst = ", connectionInstance);

    /* close connection */
    DTLS_EXAMPLE_closeConnection(connectionInstance);

    return status;
}

/*------------------------------------------------------------------*/

static void
dtls_startTimerUpcall(sbyte4 connectionInstance, ubyte4 msTimerExpire, sbyte4 future)
{
    MOC_UNUSED(msTimerExpire);
    MOC_UNUSED(future);

	myPrintIntNL("DTLS_EXAMPLE: dtls_startTimerUpcall(), connInst = ", connectionInstance);

    /* reset timer for same connectionInstance */
    TIMER_unTimer((void *)&connectionInstance, receiveTimer);
    TIMER_queueTimer((void*)&connectionInstance, receiveTimer, 15, 0);
}

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_DTLS_SRTP__)
#if !defined(__ENABLE_DIGICERT_SRTP_DTLS_EXAMPLE__)
sbyte4
srtpInitCallback(sbyte4 connectionInstance, peerDescr *pChannelDescr, ubyte2 profileId, void* keyMaterials, ubyte* mki)
{
	myPrintIntNL("DTLS_CLIENT_EXAMPLE: SrtpInitCallback(), connInst = ", connectionInstance);

    DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)"srtp_mki:");
    DEBUG_HEXDUMP(DEBUG_DTLS_EXAMPLE, (ubyte*)(mki+1), *mki);

    return OK;
}

sbyte4
srtpEncodeCallback(sbyte4 connectionInstance, peerDescr *pChannelDescr, ubyte* pData, ubyte4* pDataLength)
{
    return OK;
}
#endif
#endif

char *getpass(const char *);

static MSTATUS getPassword(
    ubyte *pBuffer,
    ubyte4 bufferLen,
    ubyte4 *pOutLen
    )
{
    MSTATUS status;
    sbyte *pPassword;
    ubyte4 passwordLen;

    *pOutLen = 0;

    /* The "getpass" function has been deprecated by GCC, however GCC
     * still has the implementation compiled into their libraries.
     * If this symbol is undefined during a build then it most likely
     * means that GCC has completely removed the function. In that case
     * the getpass function call should be updated.
     */
    pPassword = (sbyte *) getpass("Enter PEM pass phrase : ");

    status = ERR_NULL_POINTER;
    if (NULL == pPassword)
        goto exit;

    passwordLen = DIGI_STRLEN(pPassword);

    if (passwordLen > bufferLen)
        passwordLen = bufferLen;

    status = DIGI_MEMCPY(pBuffer, (ubyte *) pPassword, passwordLen);
    if (OK != status)
        goto exit;

    *pOutLen = passwordLen;

exit:

    if (pPassword)
    {
        DIGI_MEMSET(pPassword, 0, passwordLen);
    }
    return status;
}

static sbyte4
dtls_initUpcallsAndCertStores()
{
    int i;
    certDescriptor certDesc = {0};
    SizedBuffer certificate;
    MSTATUS status = OK;
	char * fullpath = NULL;
    ubyte* pw = NULL;
    ubyte4 pwLen = 0;
    /* Read PKCS8 , handle encryoted PEM */
    ubyte *pKeyBlob = NULL;
    ubyte4 keyBlobLength = 0;
#ifdef __ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__
    AsymmetricKey asymKey = {0};
    ubyte4 contentsLen;
    ubyte *pContents = NULL;
#endif

#ifdef __ENABLE_DIGICERT_TAP__
    ubyte* pBlob = NULL;
    ubyte4 blobLength = 0;
#endif /* __ENABLE_DIGICERT_TAP__ */

    /* change default settings here */
    DTLS_dtlsSettings()->funcPtrOpenStateUpcall     = (void*)dtls_openStateUpcall;
    DTLS_dtlsSettings()->funcPtrReceiveUpcall       = dtls_receiveUpCall;
    DTLS_dtlsSettings()->funcPtrStartTimer          = dtls_startTimerUpcall;
#ifdef __ENABLE_DIGICERT_DTLS_SRTP__
#if !defined(__ENABLE_DIGICERT_SRTP_DTLS_EXAMPLE__)
    DTLS_dtlsSettings()->funcPtrSrtpInitCallback    = srtpInitCallback;
    DTLS_dtlsSettings()->funcPtrSrtpEncodeCallback  = srtpEncodeCallback;
#endif
#endif
#ifdef __ENABLE_DIGICERT_SSL_ALERTS__
    DTLS_dtlsSettings()->funcPtrAlertCallback       = alertUpCall;
#endif

#if defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__)
    SSL_setServerSavePSKCallback(SSL_EXAMPLE_funcPtrSavePSK);
    SSL_setServerLookupPSKCallback(SSL_EXAMPLE_funcPtrLookupPSKParams);
    SSL_setServerDeletePSKCallback(SSL_EXAMPLE_funcPtrDeletePSK);
    SSL_setFuncPtrGetHintPSK(SSL_LOOPBACK2_EXAMPLE_funcPtrGetHintPSK);
#endif

    if (OK > (status = DIGICERT_readFile(SSL_CERT_UTILS_getFullPath(dtls_s_KeyStore, dtls_s_ServerCert, &fullpath),
    		&certDesc.pCertificate, &certDesc.certLength)))
    {
    	myPrintStringError("dtls_initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
	    goto exit;
    }

#ifdef __ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__

/* Key file can be either in PEM or DER format */
        if (OK > (status = DIGICERT_readFile(SSL_CERT_UTILS_getFullPath(dtls_s_KeyStore, dtls_s_ServerBlob, &fullpath),
            &pContents, &contentsLen)))
        {
            myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
            goto exit;
        }

#if (defined(__ENABLE_DIGICERT_TAP__) && !defined(__ENABLE_DIGICERT_TAP_EXTERN__))

        if (OK != (status = DTLS_EXAMPLE_TAPInit(dtls_s_tap_configFile,
                                                &g_pTapEntityCred,
                                                &g_pTapKeyCred)))
        {
            myPrintStringError("DTLS_EXAMPLE_TAPInit failed. status = %d\n", status);
            goto exit;
        }

        if (OK > (status = CRYPTO_INTERFACE_registerTapCtxCallback((void *)&DTLS_EXAMPLE_getTapContext)))
            goto exit;

#endif /* __ENABLE_DIGICERT_TAP__ */

        status = CRYPTO_initAsymmetricKey (&asymKey);
        if (OK != status)
            goto exit;

        status = CRYPTO_deserializeAsymKey (
                pContents, contentsLen, NULL, &asymKey);
        if (OK != status)
        {
            /* Convert the PEM to DER before calling PKCS8 function */
            if ( OK > (status = CA_MGMT_decodeCertificate( pContents, contentsLen,
                                                            &pKeyBlob, &keyBlobLength)))
            {
                goto exit;
            }

            if (OK > (status = PKCS_getPKCS8KeyEx(MOC_HW(hwAccelCtx) pKeyBlob, keyBlobLength, (ubyte*)"", 0, &asymKey)))
            {
                if (ERR_PKCS8_ENCRYPTED_KEY == status)
                {
                    if (OK > (status = DIGI_CALLOC((void**)&pw, 1, MAX_PASSWORD_SIZE)))
                    {
                        goto exit1;
                    }

                    /* Invoke the password callback. The callback will take care of casting the callback information
                     * into the appropriate type. Upon success the password should be placed in the buffer and
                     * the function should output the length of the password as well. If the operation failed then
                     * the output length should be 0 and the status should indicate the type of error that occured.
                     */
                    status = getPassword(pw, MAX_PASSWORD_SIZE, &pwLen);
                }
                if ( (OK != status) || (0 >= pwLen) )
                    goto exit1;

                if (OK > (status = PKCS_getPKCS8KeyEx(MOC_HW(hwAccelCtx) pKeyBlob, keyBlobLength, pw, pwLen, &asymKey)))
                    goto exit1;
            }
        }

        status = CRYPTO_serializeAsymKey(&asymKey, mocanaBlobVersion2, &certDesc.pKeyBlob, &certDesc.keyBlobLength);
exit1:
        CRYPTO_uninitAsymmetricKey(&asymKey, NULL);
        if (pw != NULL)
        {
            DIGI_MEMSET(pw, 0, pwLen);
            FREE(pw);
        }

        if (OK != status)
            goto exit;
#else
    if (OK > (status = DIGICERT_readFile(
            SSL_CERT_UTILS_getFullPath(dtls_s_KeyStore, dtls_s_ServerBlob, &fullpath),
            &certDesc.pKeyBlob, &certDesc.keyBlobLength)))
    {
        myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
        goto exit;
    }
#endif /* __ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__ */


    if (OK > (status = CERT_STORE_createStore(&pSslCertStore))) {
		goto exit;
     }

    certificate.length = certDesc.certLength;
    certificate.data = certDesc.pCertificate;

    if (OK > (status = CERT_STORE_addIdentityWithCertificateChain(
    		pSslCertStore, &certificate, 1, certDesc.pKeyBlob, certDesc.keyBlobLength))) {
     	goto exit;
     }

    FREE(certDesc.pCertificate); certDesc.pCertificate = 0;
    FREE(certDesc.pKeyBlob); certDesc.pKeyBlob = 0;

#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__
    /* Override the index 0 entry with  dtls_s_ServerCaCert */
    if ((dtls_s_ServerCaCert != NULL) && (COUNTOF(gDtlsRootCerts) > 0))
    {
        gDtlsRootCerts[0].fileName = dtls_s_ServerCaCert;
    }

    for (i = 0 ; i < COUNTOF(gDtlsRootCerts); ++i)
    {
    	if (OK > (status = DIGICERT_readFile(
    			SSL_CERT_UTILS_getFullPath(dtls_s_KeyStore, gDtlsRootCerts[i].fileName, &fullpath),
    		&gDtlsRootCerts[i].certData, &gDtlsRootCerts[i].certLength)))
    	{
    		myPrintStringError("dtls_initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
    		goto exit;
    	}

    	if (OK > (status = CERT_STORE_addTrustPoint(pSslCertStore, gDtlsRootCerts[i].certData, gDtlsRootCerts[i].certLength))) {
    		myPrintError("CERT_STORE_addTrustPoint:status: ", status);
    		goto exit;
    	}
    }
#endif

    exit:
	if (fullpath)
		FREE(fullpath);

    if (pKeyBlob)
        DIGI_FREE ((void**)&pKeyBlob);

#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__
    for (i = 0 ; i < COUNTOF(gDtlsRootCerts); ++i)
    {
        FREE(gDtlsRootCerts[i].certData);
    }
#endif
    FREE(certDesc.pCertificate); certDesc.pCertificate = 0;
    FREE(certDesc.pKeyBlob); certDesc.pKeyBlob = 0;

#ifdef __ENABLE_DIGICERT_TAP__
    CRYPTO_uninitAsymmetricKey(&asymKey, NULL);

    if (pBlob)
    {
        DIGI_FREE((void **)&pBlob);
    }
#endif
#ifdef __ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__
        DIGICERT_freeReadFile(&pContents);
#endif

    return status;
}

static sbyte4
dtls_uninitUpcallsAndCertStores()
{
    MSTATUS status = OK;
#if (defined(__ENABLE_DIGICERT_TAP__))
    TAP_ErrorContext *pErrContext = NULL;
#endif

#if (defined(__ENABLE_DIGICERT_TAP__))
    if (NULL != dtls_s_tap_configFile)
    {
        DIGI_FREE((void **)&dtls_s_tap_configFile);
    }

    TAP_uninit(pErrContext);
#endif

   	if (OK > (status = SSL_CERT_UTILS_releaseCertificateInfos()))
   	{
    	goto exit;
    }
   	if (OK > (status = CERT_STORE_releaseStore(&pSslCertStore)))
   	{
    	goto exit;
    }

	 if (NULL != dtls_s_ServerName)
	 {
		 FREE(dtls_s_ServerName);
	 }
	 if (NULL != dtls_s_KeyStore)
	 {
		 FREE(dtls_s_KeyStore);
	 }
	 if (NULL != dtls_s_ServerCert)
	 {
		 FREE(dtls_s_ServerCert);
	 }
	 if (NULL != dtls_s_ServerBlob)
	 {
		 FREE(dtls_s_ServerBlob);
	 }
     if (NULL != dtls_s_ServerCaCert)
     {
         FREE(dtls_s_ServerCaCert);
     }

 exit:
    return status;
}

static void
dtls_setStringParameter(char** param, char* value)
{
	*param = MALLOC((DIGI_STRLEN((const sbyte *)value))+1);
	DIGI_MEMCPY(*param, value, DIGI_STRLEN((const sbyte *)value));
	(*param)[DIGI_STRLEN((const sbyte *)value)] = '\0';
}

/*------------------------------------------------------------------*/

extern sbyte4
DTLS_EXAMPLE_getArgs(int argc, char *argv[])
{
	sbyte4 status = 0;
	int i;
	char *temp;

    int portSet=0, serverNameSet=0, keyStoreSet=0, serverCertSet=0, serverBlobSet=0, serverCaCertSet=0;

#if (defined(__ENABLE_DIGICERT_TAP__))
    int tapConfigFileSet = 0;
    int keySourceSet=0;
#endif /* __ENABLE_DIGICERT_TAP__ */

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
//	myPrintIntNL("Argc= ", argc);
//	for (i = 0; i < argc; i++) {
//		myPrintInt("Argv[", i);
//		myPrintStringNL("]= ", argv[i]);
//	}
#endif

	dtls_s_getArgs_called++;
	for (i = 1; i < argc; i++)
	{
		if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_port") == 0)
		{
			if (++i < argc)
			{
				temp = argv[i];
				dtls_s_ServerPort = (unsigned short) DIGI_ATOL((const sbyte *)temp,NULL);
				portSet = 1;
			}
			continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_servername") == 0)
		{
			{
				if (++i < argc)
				{
					dtls_setStringParameter(&dtls_s_ServerName, argv[i]);
					serverNameSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_certpath") == 0)
		{
			{
				if (++i < argc)
				{
					dtls_setStringParameter(&dtls_s_KeyStore, argv[i]);
					keyStoreSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_server_cert") == 0)
		{
			{
				if (++i < argc)
				{
					dtls_setStringParameter(&dtls_s_ServerCert, argv[i]);
					serverCertSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_server_keyblob") == 0)
		{
			{
				if (++i < argc)
				{
					dtls_setStringParameter(&dtls_s_ServerBlob, argv[i]);
					serverBlobSet = 1;
				}
				continue;
			}
		}
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_server_cacert") == 0)
        {
            {
                if (++i < argc)
                {
                    dtls_setStringParameter(&dtls_s_ServerCaCert, argv[i]);
                    serverCaCertSet = 1;
                }
                continue;
            }
        }
#if (defined(__ENABLE_DIGICERT_TAP__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_tap_keysource") == 0)
        {
            if (++i < argc)
            {
                setStringParameter((char**)&dtls_s_tap_keySource, argv[i]);
                keySourceSet = 1;
            }
            continue;
        }
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_tap_config_file") == 0)
        {
            {
                if (++i < argc)
                {
                    setStringParameter(&dtls_s_tap_configFile, argv[i]);
                    tapConfigFileSet = 1;
                }
                continue;
            }
        }
#endif /* __ENABLE_DIGICERT_TAP__ */
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_resumption") == 0)
        {
            {
                if (++i < argc)
                {
                    dtls_s_resumption =  (unsigned short) DIGI_ATOL((const sbyte *)argv[i], NULL);
                }
                continue;
            }
        }
#if (defined(__ENABLE_DIGICERT_TLS13__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_key_update") == 0)
        {
            {
                if (++i < argc)
                {
                    dtls_s_key_update =  (unsigned short) DIGI_ATOL((const sbyte *)argv[i], NULL);
                }
                continue;
            }
        }
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_post_auth") == 0)
        {
            {
                if (++i < argc)
                {
                    dtls_s_post_auth =  (unsigned short) DIGI_ATOL((const sbyte *)argv[i], NULL);
                }
                continue;
            }
        }
#if defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_s_max_early_data_size") == 0)
        {
            {
                if (++i < argc)
                {
                    dtls_s_maxEarlyDataSize = atoi(argv[i]);
                }
                continue;
            }
        }
#endif
#endif /* __ENABLE_DIGICERT_TLS13__ */
	}

	/*Set defaults if nothing entered from command line*/
	if (!portSet)
	{
		dtls_s_ServerPort = DTLS_S_DEF_PORT;
	}
	if (!serverNameSet)
	{
		dtls_setStringParameter(&dtls_s_ServerName, DTLS_S_DEF_SERVERNAME);
	}
	if (!keyStoreSet)
	{
		dtls_setStringParameter(&dtls_s_KeyStore, DTLS_S_DEF_KEYSTORE);
	}
	if (!serverCertSet)
	{
		dtls_setStringParameter(&dtls_s_ServerCert, DTLS_S_DEF_SERVERCERT);
	}
	if (!serverBlobSet)
	{
		dtls_setStringParameter(&dtls_s_ServerBlob, DTLS_S_DEF_SERVERBLOB);
	}
    if (!serverCaCertSet)
    {
        dtls_setStringParameter(&dtls_s_ServerCaCert, DTLS_S_DEF_TRUSTCERT);
    }
#if (defined(__ENABLE_DIGICERT_TAP__))
    if (!keySourceSet)
    {
        setStringParameter((char**)&dtls_s_tap_keySource, DEF_TAP_KEYSOURCE);
    }
    if (!tapConfigFileSet)
    {
        setStringParameter(&dtls_s_tap_configFile, TPM2_CONFIGURATION_FILE);
    }
    if(DIGI_STRCMP((const sbyte *)dtls_s_tap_keySource, (const sbyte *)"TPM2") == 0)
    {
        dtls_s_ssls_TapProvider = TAP_PROVIDER_TPM2;
    }
    else if(DIGI_STRCMP((const sbyte *)dtls_s_tap_keySource, (const sbyte *)"PKCS11") == 0)
    {
        dtls_s_ssls_TapProvider = TAP_PROVIDER_PKCS11;
    }
    else
    {
        status = ERR_TAP_NO_PROVIDERS_AVAILABLE;
    }
#endif /* __ENABLE_DIGICERT_TAP__ */

	return status;
}

/*------------------------------------------------------------------*/

extern int
DTLS_EXAMPLE_main(void* dummy)
{
	MSTATUS				status = OK;
    sbyte4              ret = OK;

    MOC_UNUSED(dummy);
    gMocanaAppsRunning++; /* key generation can take time */

	if (dtls_s_getArgs_called == 0) {
		DTLS_EXAMPLE_getArgs(0,NULL); /* Initialize parameters to default values */
	}

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
	myPrintNL("Entering DTLS_EXAMPLE_main...");
	myPrintIntNL("dtls_s_ServerPort: ", dtls_s_ServerPort);
	myPrintStringNL("dtls_s_ServerName: ", dtls_s_ServerName);
	myPrintStringNL("dtls_s_KeyStore: ", dtls_s_KeyStore);
	myPrintStringNL("dtls_s_ServerCert: ", dtls_s_ServerCert);
	myPrintStringNL("dtls_s_ServerBlob: ", dtls_s_ServerBlob);
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__
    myPrintStringNL("dtls_s_ServerCaCert: ", dtls_s_ServerCaCert);
#endif
#if (defined(__ENABLE_DIGICERT_TLS13__))
    myPrintIntNL("dtls_s_key_update: ", dtls_s_key_update);
    myPrintIntNL("dtls_s_post_auth: ", dtls_s_post_auth);
#if defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
    myPrintIntNL("dtls_s_max_early_data_size: ", dtls_s_maxEarlyDataSize);
#endif
#endif
#endif /* __ENABLE_DIGICERT_DEBUG_CONSOLE__ */

    if (NULL == (pDtlsBuffer = MALLOC(DTLS_BUFFER_LEN)))
        goto exit;

	if (OK > (status = SSL_CERT_UTILS_populateCertificateDir(dtls_s_KeyStore)))
	{
		myPrintError("SSL_CERT_UTILS_populateCertificateStore::status ", status);
		goto exit;
	}

	if (OK > (status = SSL_CERT_UTILS_releaseCertificateInfos()))
	{
		myPrintError("SSL_CERT_UTILS_releaseCertificateInfos::status ", status);
		goto exit;
	}

    if (0 > (status = DTLS_init(MAX_SSL_CONNECTIONS_ALLOWED, MAX_SSL_CONNECTIONS_ALLOWED)))
    {
		myPrintError("DTLS_init::status ", status);
		goto exit;
    }

	if (OK > (status = dtls_initUpcallsAndCertStores()))
	{
		myPrintError("dtls_initUpcallsAndCertStores::status ", status);
		goto exit;
	}

    DTLS_EXAMPLE_startFakeServer(dtls_s_ServerPort);

exit:
#if defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13__)
    if (g_pPSK != NULL)
    {
        (void) DIGI_FREE((void **)&g_pPSK);
    }
    if (g_pPSKIdentity != NULL)
    {
        (void) DIGI_FREE((void **)&g_pPSKIdentity);
    }
#endif

    if (pDtlsBuffer)
    {
        FREE(pDtlsBuffer);
    }

    ret = DTLS_shutdown();

    if (0 > ret)
    {
		myPrintError("DTLS_EXAMPLE::status ", ret);
    }

#if defined(__ENABLE_DIGICERT_TAP__)
    /* Free module list */
    status = TAP_freeModuleList(&g_moduleList);
    if (OK != status)
        printf("TAP_freeModuleList : %d\n", status);

    if (g_pTapEntityCred)
    {
        TAP_UTILS_clearEntityCredentialList(g_pTapEntityCred);
        DIGI_FREE((void **)&g_pTapEntityCred);
    }

    if (g_pTapKeyCred)
    {
        TAP_UTILS_clearCredentialList(g_pTapKeyCred);
        DIGI_FREE((void **)&g_pTapKeyCred);
    }
#endif

    /* in your design, you will want to wait for upper layer to signal it's dead */
    RTOS_sleepMS(2000);

	if (OK > (ret = DTLS_releaseTables()))
	{
		myPrintError("DTLS_releaseTables::status ", ret);
	}

	if (OK > (ret = dtls_uninitUpcallsAndCertStores()))
	{
		myPrintError("dtls_uninitUpcallsAndCertStores::status ", ret);
	}

	myPrintIntNL("DTLS_EXAMPLE_main: ret: ", ret);
	myPrintIntNL("DTLS_EXAMPLE_main: status: ", status);

#if (defined(__ENABLE_DIGICERT_TAP__))
    if (dtls_s_tap_keySource != NULL)
    {
        FREE(dtls_s_tap_keySource);
        dtls_s_tap_keySource = NULL;
    }
#endif

    gMocanaAppsRunning--;

    return status;
}
#endif /* __ENABLE_DIGICERT_EXAMPLES__ */
#endif /* defined(__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__) && !defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__) */
