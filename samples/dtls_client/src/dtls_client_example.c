/*
 * dtls_client_example.c
 *
 * Implementation of an asynchronous DTLS client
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

#if defined( __ENABLE_DIGICERT_DTLS_CLIENT_EXAMPLE__ ) && !defined(__ENABLE_DIGICERT_DTLS_SERVER_EXAMPLE__)
#if (defined(__ENABLE_DIGICERT_EXAMPLES__) || defined(__ENABLE_DIGICERT_BIN_EXAMPLES__))

#include "../common/mtypes.h"
#include "../common/mocana.h"
#include "../common/mdefs.h"
#include "../common/merrors.h"
#include "../common/mrtos.h"
#include "../common/mudp.h"
#include "../common/random.h"
#include "../common/debug_console.h"
#include "../crypto/ca_mgmt.h"
#include "../common/sizedbuffer.h"
#include "../ssl/ssl.h"
#include "../crypto/cert_store.h"
#include "../dtls/dtls.h"
#include "../common/timer.h"
#include "../common/moc_net.h"
#include "../crypto/pubcrypto.h"
#include "../crypto/pkcs_key.h"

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
#include "ssl_cert_utils.h"

/*------------------------------------------------------------------*/

#if defined(WIN32)
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400
#include <windows.h>

#if defined(_DEBUG)
#include <crtdbg.h>
#endif
#endif

#define UDP_BUFMAX 3072
/*------------------------------------------------------------------*/
/* Hard coded parameter defaults.                                   */
/*------------------------------------------------------------------*/
#if defined(__ENABLE_DIGICERT_DTLS_EXAMPLE_INTEROP_TEST__)
#define UDP_TIMEOUT				(10)
#else
#define UDP_TIMEOUT				(20)
#endif
#define PAGENAME_TEST			"Test"
#define PAGENAME_TEST_LEN		(177)
#define PAGENAME_A				"a"
#define PAGENAME_A_LEN			(4)
#define PAGENAME_Q				"q"
#define PAGENAME_QUIT			"quit"
#define PAGENAME_Q_LEN			(139)
#define PAGENAME_TEST_RESP      "GET /Test HTTP/1.0\r\n\r\n"
#define PAGENAME_TEST_RESP_LEN  (22)

#define DEFAULT_KEYSTORE_DIRECTIORY 	"./keystore"
#define DTLS_C_DEF_IP            		"127.0.0.1"
/* #define DTLS_C_DEF_PORT           	SSL_DEFAULT_TCPIP_PORT */
#define DTLS_C_DEF_PORT           		(1440)
#define DTLS_C_DEF_KEYSTORE      		DEFAULT_KEYSTORE_DIRECTIORY
#ifdef __ENABLE_DIGICERT_TLS13__
#define DTLS_C_DEF_DTLSVERSION   		(252)			/* DTLS 1.3 */
#else
#define DTLS_C_DEF_DTLSVERSION   		(253)			/* DTLS 1.2 */
#endif
#define DTLS_C_DEF_PAGENAME      		PAGENAME_TEST
#define DTLS_C_DEF_SERVERNAME    		"webapptap.securitydemos.net"

#ifdef __ENABLE_DIGICERT_ECC__
#define DTLS_C_DEF_SERVERCERT           "ECCCertCA384.der"
#define DTLS_C_DEF_CLIENTCERT           "ClientECCCertCA384.der"
#if (defined(__ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__))
#define DTLS_C_DEF_CLIENTBLOB           "ClientECCCertCA384Key.pem"
#else
#define DTLS_C_DEF_CLIENTBLOB           "ClientECCCertCA384Key.dat"
#endif

#else /*__ENABLE_DIGICERT_ECC__*/
#ifndef __DISABLE_DIGICERT_SSL_RSA_SUPPORT__
#define DTLS_C_DEF_SERVERCERT    		"RSACertCA.der"

#define DTLS_C_DEF_CLIENTCERT    		"ClientRSACert.der"
#define DTLS_C_DEF_CLIENTBLOB    		"ClientRSACertKey.pem"
#endif
#endif /*__ENABLE_DIGICERT_ECC__*/

#if defined(__ENABLE_DIGICERT_TAP__)
#include "../common/tpm2_path.h"
#define DEF_TAP_KEYSOURCE           "TPM2"
#endif  /* __ENABLE_DIGICERT_TAP__ */

/*------------------------------------------------------------------*/
/* Forward Function Declarations                                    */
/*------------------------------------------------------------------*/
extern sbyte4 DTLS_CLIENTEXAMPLE_getArgs(int argc, char *argv[]);
extern int    DTLS_CLIENTEXAMPLE_main(void* dummy);

/*------------------------------------------------------------------*/
/* Parameters filled in from args (or elsewhere)                    */
/*------------------------------------------------------------------*/
static char * 		   dtls_c_ServerIpAddr   = NULL;
static unsigned short  dtls_c_ServerPort     = DTLS_C_DEF_PORT;
static char * 		   dtls_c_ServerName     = NULL;
static char * 		   dtls_c_KeyStore       = NULL;
static unsigned short  dtls_c_DtlsVersion    = DTLS_C_DEF_DTLSVERSION;
static char * 		   dtls_c_PageName       = NULL;
static char * 		   dtls_c_ServerCert     = NULL;
static char * 		   dtls_c_ClientCert     = NULL;
static char * 		   dtls_c_ClientBlob     = NULL;
static unsigned short  dtls_c_ClientCertCb   = 0;
static intBoolean      dtls_c_getArgs_called = 0;
#if (defined(__ENABLE_DIGICERT_TLS13__))
static unsigned short  dtls_c_key_update     = 0;
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__))
static unsigned short  dtls_c_new_ticket     = 0;
#if (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
static sbyte *         dtls_c_EarlyData      = NULL;
#endif
#endif
#endif

#if (defined(__ENABLE_DIGICERT_TAP__))
static char *                   dtls_c_tap_configFile      = NULL;
static sbyte *                  dtls_c_tap_keySource       = NULL;
static ubyte2                   dtls_c_TapProvider         = 0;

static TAP_Context              *g_pTapContext             = NULL;
static TAP_EntityCredentialList *g_pTapEntityCred          = NULL;
static TAP_CredentialList       *g_pTapKeyCred             = NULL;
static TAP_ModuleList g_moduleList                         = { 0 };
#endif /* __ENABLE_DIGICERT_TAP__ */

static certStorePtr pClientSslCertStore;

static RootCertInfo gDtlsRootCerts[] =
{
		{kRSACertIdx, DTLS_C_DEF_SERVERCERT, 0, 0 },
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

#define myPrintStatus(fmt, ...) \
    do {\
        printf(fmt"\n", ##__VA_ARGS__);\
    } while (0);

/*------------------------------------------------------------------*/

#define LINE_SIZE                       (1000)
#define ipv4_addr(a,b,c,d)              ((a<<24)+(b<<16)+(c<<8)+d)

/*------------------------------------------------------------------*/

#if defined(WIN32)
static BOOL WINAPI HandlerRoutine(DWORD dw)
{
    return TRUE;
}
#endif

/*------------------------------------------------------------------*/

#if (defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__))
#define MAX_PSK_FILE_LEN 256

static tls13PSKList *g_pTls13PSKList = NULL;
static int           count           = 0;
static int           gSendBye        = 0;

/* frees g_pTls13PSKList which contains all tls13PSKList objects
 * generated by myGetPSKCallback */
static void freePSKList()
{
    tls13PSKList *pTemp = NULL;
    tls13PSKList *pHead = g_pTls13PSKList;

    if (NULL == g_pTls13PSKList)
        return;

    while (NULL != pHead)
    {
        pTemp = pHead;
        pHead = pHead->pNextPSK;
        if (NULL != pTemp->pPSK)
        {
            if (NULL != pTemp->pPSK->pskTLS13Identity)
            {
                DIGI_FREE((void **) &pTemp->pPSK->pskTLS13Identity);
            }
            DIGI_FREE((void **) &pTemp->pPSK);
        }

        if (NULL != pTemp->pPskData)
        {
            DIGI_FREE((void **) &pTemp->pPskData);
        }

        DIGI_FREE((void **) &pTemp);
    }
}

/*------------------------------------------------------------------*/

static sbyte4 myGetPSKCallback(
    sbyte4 connectionInstance, sbyte* ServerInfo, ubyte4 serverInfoLen,
    void *pUserData, void **ppPSKs, ubyte2 *pNumPSKs,
    ubyte *selectedIndex, intBoolean *pFreeMemory)
{
    MSTATUS status = ERR_GENERAL;
    ubyte4 i = 0;
    ubyte pPskFile[MAX_PSK_FILE_LEN] = { 0 };
    tls13PSKList *pHead = NULL;
    tls13PSKList *pTemp = NULL;
    tls13PSKList **ppCur = &pHead;

/*
    if (TRUE == sslc_useExternalPsk)
    {
        status = DIGI_CALLOC((void **) &pHead, 1, sizeof(tls13PSKList));
        if (OK != status)
        {
            goto exit;
        }

        status = SSL_serializePSK(
            &externalPsk, &(pHead->pPskData), &(pHead->pskDataLen));
        if (OK != status)
        {
            goto exit;
        }

        i = 1;
        *pFreeMemory = TRUE;
    }
    else
    {
*/
        for (; i < count; i++)
        {
            status = DIGI_CALLOC((void **) ppCur, 1, sizeof(tls13PSKList));
            if (OK != status)
            {
                goto exit;
            }

            sprintf((char *) pPskFile, "client%d.psk", i);

#if defined(__ENABLE_DIGICERT_DATA_PROTECTION__)
            status = DIGICERT_readFileEx((char *)pPskFile, &((*ppCur)->pPskData), &((*ppCur)->pskDataLen), TRUE);
#else
            status = DIGICERT_readFile((char *) pPskFile, &((*ppCur)->pPskData), &((*ppCur)->pskDataLen));
#endif
            if (OK != status)
            {
                goto exit;
            }

            ppCur = &((*ppCur)->pNextPSK);
        }

        if (NULL == g_pTls13PSKList)
        {
            g_pTls13PSKList = pHead;
        }
        else
        {
            /* Append new list to end of global list */
            pTemp = g_pTls13PSKList;
            while (NULL != pTemp->pNextPSK)
                pTemp = pTemp->pNextPSK;

            pTemp->pNextPSK = pHead;
        }

        *pFreeMemory = FALSE;
   /* } */

    *ppPSKs = pHead;
    *pNumPSKs = i;
    *selectedIndex = 0;

exit:

    return status;
}

/*------------------------------------------------------------------*/

static sbyte4 SSL_CLIENT_savePSKCallback(
    sbyte4 connectionIndtance, sbyte* pServerInfo, ubyte4 serverInfoLen,
    void *pUserData, ubyte *pPsk, ubyte4 pskLen)
{
    MSTATUS status;
    ubyte pPskFile[MAX_PSK_FILE_LEN] = { 0 };

    sprintf((char *) pPskFile, "client%d.psk", count);

#if defined(__ENABLE_DIGICERT_DATA_PROTECTION__)
    status = DIGICERT_writeFileEx((char*)pPskFile, pPsk, pskLen, TRUE);
#else
    status = DIGICERT_writeFile((char *) pPskFile, pPsk, pskLen);
#endif

    if (OK != status)
    {
        goto exit;
    }

    count++;

exit:

    return status;
}
#endif

/*------------------------------------------------------------------*/

static sbyte4
DTLS_EXAMPLE_sendPendingData(sbyte4 connectionInstance)
{
    sbyte4     status = 0;
    ubyte      pSendBuffer[2048];
    ubyte4     numBytes = 2048;
    peerDescr *pPeerDescr;

    if (OK > (status = DTLS_getPeerDescr(connectionInstance, (const peerDescr**)&pPeerDescr)))
        goto exit;

    while (1)
    {
        numBytes = 2048;

        status = DTLS_getSendBuffer(connectionInstance, pSendBuffer, &numBytes);

        if (OK > status || 0 >= numBytes)
            break;

        DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)"outgoing header:");
        DEBUG_HEXDUMP(DEBUG_DTLS_EXAMPLE, pSendBuffer, 5);

        if (OK > (status = UDP_send(pPeerDescr->pUdpDescr, pSendBuffer, numBytes)))
            break;
    }

exit:
    if (ERR_SSL_NO_DATA_TO_SEND == status)
        status = OK;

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
static ubyte exitLoop = 0;

static sbyte4
alertUpCall(sbyte4 connectionInstance, sbyte4 alertId, sbyte4 alertClass)
{
    DEBUG_PRINT(DEBUG_DTLS_EXAMPLE, (sbyte*)"DTLS_EXAMPLE: alertUpCall(), ");
    DEBUG_PRINTSTR1INT1(DEBUG_DTLS_EXAMPLE, (sbyte*) "alertClass ", alertClass);
    DEBUG_PRINTSTR1INT1(DEBUG_DTLS_EXAMPLE, (sbyte*) ", alertId ", alertId);
    DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)"");

    /* close notify */
    if (0 == alertId && 1 == alertClass)
    {
        exitLoop = 1;
        return 0;
    }

    /* do not close connection in the callback function */
    /* return negative value to indicate error so application can perform necessary cleanup */
    return -1;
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
        if (dtls_c_TapProvider == TAP_PROVIDER_PKCS11)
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

        /*ppTapContext    = g_pTapContext;*/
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
    TAP_Context *pTapContext = NULL;
    TAP_ErrorContext *pErrContext = NULL;
    ubyte tapInit = FALSE;
    ubyte gotModuleList = FALSE;
    ubyte contextInit = FALSE;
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
    configInfoList.pConfig[0].provider = dtls_c_TapProvider;

    status = TAP_init(&configInfoList, pErrContext);
    if (OK != status)
    {
        printf("TAP_init : %d", status);
        goto exit;
    }
    tapInit = TRUE;

    status = TAP_getModuleList(NULL, dtls_c_TapProvider, NULL,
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

    if (dtls_c_TapProvider == TAP_PROVIDER_PKCS11)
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
        myPrintStatus("Failed to get credentials from Credential configuration file status : %d", status);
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
            myPrintStatus("TAP_UTILS_freeConfigInfoList : %d", status);
    }

    return status;

}
#endif  /* __ENABLE_DIGICERT_TAP__ */


/*------------------------------------------------------------------*/

static sbyte4
DTLS_EXAMPLE_sendMessage(sbyte4 connectionInstance, sbyte *pBuffer, sbyte4 bufSize)
{
    sbyte4  numBytesSent = 0;
    sbyte4  retBytesSent;
    sbyte4  status = 0;

    /* make sure to send all pending data before we send the actual message */
    if (0 > (status = DTLS_EXAMPLE_sendPendingData(connectionInstance)))
        goto exit;

    while ((0 <= status) && (numBytesSent < bufSize))
    {
        if (0 > (status = DTLS_sendMessage(connectionInstance, numBytesSent + pBuffer, bufSize - numBytesSent, &retBytesSent)))
            goto exit;

        numBytesSent = numBytesSent + retBytesSent;

        if (0 > (status = DTLS_EXAMPLE_sendPendingData(connectionInstance)))
            goto exit;
    }

exit:
    return status;
}

/*------------------------------------------------------------------*/

static ubyte *receiveTimer = NULL;

static MSTATUS
receiveTimerCallbackFunc(void *s, ubyte* type)
{
    sbyte4 connectionInstance = (sbyte4)((uintptr)s);
    myPrintIntNL("DTLS_EXAMPLE: receiveTimerCallbackFunc(), connInst = ", connectionInstance);

    /* close connection */
    DTLS_EXAMPLE_closeConnection(connectionInstance);
    return OK;
}

/*------------------------------------------------------------------*/

static sbyte4 bufIndex;
static sbyte* pDtlsClientBuffer = NULL;

static void
dtls_receiveClientUpCall(sbyte4 connectionInstance, ubyte *pData, ubyte4 dataLen)
{
    if (0 < dataLen)
    {
        /* DEBUG_HEXDUMP(DEBUG_DTLS_EXAMPLE, pData, dataLen); */
        DIGI_MEMCPY(pDtlsClientBuffer + bufIndex, pData, dataLen);
        bufIndex += dataLen;

        myPrintIntNL("dataLen= ", dataLen);
        myPrintStringNL("Results=\n", pDtlsClientBuffer);
    }
}

/*------------------------------------------------------------------*/
static ubyte           sessionIdLen;
static ubyte           sessionId[SSL_MAXSESSIONIDSIZE];
static ubyte           dtlsMasterSecret[SSL_MASTERSECRETSIZE];

static sbyte4
dtls_openStateClientUpcall(sbyte4 connectionInstance, sbyte4 isRehandshake)
{
    MSTATUS status = OK;
    sbyte   buffer[38];

    if (!isRehandshake)
    {
        DTLS_getClientSessionInfo(connectionInstance, &sessionIdLen, sessionId, dtlsMasterSecret);

        myPrintIntNL("sessionIdLen: ", sessionIdLen);
        myPrintStringNL("sessionId and masterSecret:", "");
        DEBUG_HEXDUMP(DEBUG_DTLS_EXAMPLE, sessionId, sessionIdLen);
        DEBUG_HEXDUMP(DEBUG_DTLS_EXAMPLE, dtlsMasterSecret, SSL_MASTERSECRETSIZE);
#if defined(__ENABLE_DIGICERT_SSL_HEARTBEAT_RFC_6520__)
        status = SSL_sendHeartbeatMessage(connectionInstance);
        if (0 > (status = DTLS_EXAMPLE_sendPendingData(connectionInstance)))
            return status;
#endif
        myPrintIntNL("secure connection established! connectionInstance = ", connectionInstance);

#if defined(__ENABLE_DIGICERT_TLS13__)
        if (1 == dtls_c_key_update)
        {
            status = DTLS_sendKeyUpdateRequest(connectionInstance, 1);
            if (OK != status)
            {
                myPrintError("DTLS_sendKeyUpdateRequest::status: ", status);
            }
        }
        else
#endif
        {
#if !defined(__ENABLE_DIGICERT_DTLS_EXAMPLE_INTEROP_REHANDSHAKE_TEST__)

#if defined(__ENABLE_DIGICERT_TLS13_PSK__)
            if (gSendBye)
            {
                if (OK > (status = DTLS_EXAMPLE_sendMessage(connectionInstance, "bye", 3)))
                {
                    myPrintError("DTLS_EXAMPLE_sendMessage::status: ", status);
                }
            }
            else
#endif
            {
                sprintf((char*)buffer, "GET /%s HTTP/1.0\r\n\r\n", dtls_c_PageName);
                if (OK > (status = DTLS_EXAMPLE_sendMessage(connectionInstance, buffer, strlen((const char*)buffer))))
                {
                    myPrintError("DTLS_EXAMPLE_sendMessage::status: ", status);
                }
            }
#endif
        }
    }
    return status;
}

/*------------------------------------------------------------------*/

static void
dtls_startTimerClientUpcall(sbyte4 connectionInstance, ubyte4 msTimerExpire, sbyte4 future)
{
    MOC_UNUSED(msTimerExpire);
    MOC_UNUSED(future);

    /* reset timer for same connectionInstance */
    TIMER_unTimer((void *)&connectionInstance, receiveTimer);
    TIMER_queueTimer((void*)&connectionInstance, receiveTimer, UDP_TIMEOUT, 0);
    myPrintIntNL("DTLS_EXAMPLE: dtls_startTimerClientUpcall(), connInst = ", connectionInstance);
}

/*------------------------------------------------------------------*/

static sbyte4
DTLS_LOOPBACK_EXAMPLE_simulateAsyncUDP(peerDescr *pPeerDescr, sbyte4 connectionInstance)
{
	MSTATUS status = OK;
    ubyte   udpBuffer[UDP_BUFMAX];
    ubyte4  numBytes = UDP_BUFMAX;
    ubyte  *pRecvBuffer;
    ubyte4  retProtocol;
    ubyte  *pDummy;
    ubyte4  dummyLen;
    ubyte4 count = 0;

    while (0 == exitLoop)
    {
        ubyte4 nRet;

       if (OK > (status = DTLS_checkHandshakeTimer(connectionInstance)))
        {
    	    myPrintError("DTLS_checkHandshakeTimer::status: ", status);
            goto exit;
        }

       if (OK > (status = DTLS_EXAMPLE_sendPendingData(connectionInstance)))
        {
    	    myPrintError("DTLS_EXAMPLE_sendPendingData::status: ", status);
            goto exit;
        }

        if (OK > (status = UDP_recv(pPeerDescr->pUdpDescr, udpBuffer, UDP_BUFMAX, &nRet)))
        {
    		myPrintError("UDP_recv::status: ", status);
       		goto idle;
        }

        numBytes = UDP_BUFMAX;
        if (nRet > 0)
        {

            DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)"incoming header:");
            DEBUG_HEXDUMP(DEBUG_DTLS_EXAMPLE, udpBuffer, 5);

            if (OK > (status = DTLS_recvMessage(connectionInstance, udpBuffer, nRet, &pDummy, &dummyLen)))
                break;

            if (OK > (status = DTLS_getRecvBuffer(connectionInstance, &pRecvBuffer, &numBytes, &retProtocol)))
                break;

            dtls_receiveClientUpCall(connectionInstance, pRecvBuffer, numBytes);

            if (26 == retProtocol)
            {
                count++;
                if (2 == count)
                {
                    DTLS_EXAMPLE_sendMessage(connectionInstance, "stop", 4);
                }
            }
            else if (21 == retProtocol) /* SSL_ALERT */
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
                    TIMER_unTimer((void *)&connectionInstance, receiveTimer);
                    DTLS_EXAMPLE_closeConnection(connectionInstance);
                    exitLoop = 1;
                    goto exit;
                }
            }

            if (pRecvBuffer && numBytes > 0)
            {
            	if((0 == strcmp(PAGENAME_TEST, dtls_c_PageName)) && (PAGENAME_TEST_LEN == numBytes || PAGENAME_TEST_RESP_LEN == numBytes))
            	{
                    if(PAGENAME_TEST_RESP_LEN == numBytes)
                    {
                        sbyte4 cmp = -1;
                        (void) DIGI_MEMCMP(PAGENAME_TEST_RESP, pRecvBuffer, PAGENAME_TEST_RESP_LEN, &cmp);
                        if (!cmp) goto exit;
                    }
                    else
                    {
                        goto exit;
                    }
            	}
            	else if((0 == strcmp(PAGENAME_A, dtls_c_PageName)) && PAGENAME_A_LEN == numBytes)
            	{
            		goto exit;
            	}
            	else if((0 == strcmp(PAGENAME_Q, dtls_c_PageName)) && PAGENAME_Q_LEN == numBytes)
            	{
            		goto exit;
            	}
            	else if((0 == strcmp(PAGENAME_QUIT, dtls_c_PageName)) && PAGENAME_Q_LEN == numBytes)
            	{
            		goto exit;
            	}
                numBytes = 0;
            }
        }

idle:
		/* myPrintStringNL("DTLS_LOOPBACK_EXAMPLE_simulateAsyncUDP::----------> IDLE", ""); */
        bufIndex = 0;
        DIGI_MEMSET((ubyte *)pDtlsClientBuffer, 0x00, UDP_BUFMAX);
        RTOS_sleepMS(50);

        if (OK > (status = TIMER_checkTimer(receiveTimer)))
        {
    	    myPrintError("TIMER_checkTimer::status: ", status);
            goto exit;
        }
    }

    if (OK > status)
    {
    	myPrintIntNL("DTLS_LOOPBACK_EXAMPLE_simulateAsyncUDP: status = ", status)
    }
    else
    {
        status = OK;
    }

exit:
    if (OK > status)
    {
        TIMER_unTimer((void *)&connectionInstance, receiveTimer);
        DTLS_EXAMPLE_closeConnection(connectionInstance);
    }

    return status;
}

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_DTLS_SRTP__
sbyte4
srtpInitCallback(sbyte4 connectionInstance, peerDescr *pChannelDescr, ubyte2 profileId, void* keyMaterials, ubyte* mki)
{
	myPrintIntNL("DTLS_CLIENT_EXAMPLE: SrtpInitCallback(), connInst = ", connectionInstance)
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


/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_SSL_NEW_HANDSHAKE__
sbyte4
newHandShakeUpcall(sbyte4 connectionInstance, sbyte4 *pRetDoRehandshake, sbyte4 *pRetDoSessionResumption)
{
    *pRetDoRehandshake = TRUE;
    *pRetDoSessionResumption = FALSE;

    return OK;
}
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

/*------------------------------------------------------------------*/
static int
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
    AsymmetricKey asymKey = { 0 };

#ifdef __ENABLE_DIGICERT_TAP__
    MKeyOperatorDataReturn pOutputData;
    ubyte *pKeyData = NULL;
    ubyte4  keyDataLen = 0;
    ubyte4  keyType;
    /* If .dat file is being loaded as the key */
    ubyte* pBlob = NULL;
    ubyte4 blobLength = 0;
#endif /* __ENABLE_DIGICERT_TAP__ */

	DTLS_dtlsSettings()->funcPtrClientOpenStateUpcall = dtls_openStateClientUpcall;
	DTLS_dtlsSettings()->funcPtrClientReceiveUpcall   = dtls_receiveClientUpCall;
	DTLS_dtlsSettings()->funcPtrClientStartTimer      = dtls_startTimerClientUpcall;
#ifdef __ENABLE_DIGICERT_DTLS_SRTP__
	DTLS_dtlsSettings()->funcPtrSrtpInitCallback      = srtpInitCallback;
	DTLS_dtlsSettings()->funcPtrSrtpEncodeCallback    = srtpEncodeCallback;
#endif
#ifdef __ENABLE_DIGICERT_SSL_NEW_HANDSHAKE__
	DTLS_dtlsSettings()->funcPtrNewHandshakeCallback  = newHandShakeUpcall;
#endif
#ifdef __ENABLE_DIGICERT_SSL_ALERTS__
	DTLS_dtlsSettings()->funcPtrAlertCallback         = alertUpCall;
#endif

	if (OK > (status = CERT_STORE_createStore(&pClientSslCertStore))) {
		myPrintError("dtls_initUpcallsAndCertStores::CERT_STORE_createStore::status:  ", status);
		goto exit;
	}
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__
    if (0 == dtls_c_ClientCertCb)
    {
        if (OK > (status = DIGICERT_readFile(SSL_CERT_UTILS_getFullPath(dtls_c_KeyStore, dtls_c_ClientCert, &fullpath),
                &certDesc.pCertificate, &certDesc.certLength)))
        {
            myPrintStringError("dtls_initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
            goto loadtrustchain;
        }

        printf("dtls_c_ClientBlob is %s\n", SSL_CERT_UTILS_getFullPath(dtls_c_KeyStore, dtls_c_ClientBlob, &fullpath));
        if(NULL != fullpath)
        {
#ifdef __ENABLE_DIGICERT_TAP__
            if (OK != (status = DTLS_EXAMPLE_TAPInit(dtls_c_tap_configFile,
                                                    &g_pTapEntityCred,
                                                    &g_pTapKeyCred)))
            {
                DEBUG_ERROR(DEBUG_SSL_EXAMPLE,"DTLS_EXAMPLE_TAPInit failed. status = %d\n", status);
                goto exit;
            }

            if (OK > (status = CRYPTO_INTERFACE_registerTapCtxCallback((void *)&DTLS_EXAMPLE_getTapContext)))
                goto exit;
#endif
#if (defined(__ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__))

            AsymmetricKey asymKey;
            ubyte4 contentsLen;
            ubyte *pContents = NULL;

            /* Key file can be either in PEM or DER format */
            if (OK > (status = DIGICERT_readFile(fullpath,
                &pContents, &contentsLen)))
            {
                myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
                goto loadtrustchain;
            }

            status = CRYPTO_initAsymmetricKey (&asymKey);
            if (OK != status)
                goto exit1;

            status = CRYPTO_deserializeAsymKey (
                pContents, contentsLen, NULL, &asymKey);
            if (OK != status)
            {
                /* Convert the PEM to DER before calling PKCS8 function */
                if ( OK > (status = CA_MGMT_decodeCertificate( pContents, contentsLen,
                                                                &pKeyBlob, &keyBlobLength)))
                {
                    goto exit1;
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
            if (pContents)
                FREE(pContents);
            CRYPTO_uninitAsymmetricKey(&asymKey, NULL);

            if (OK != status)
                goto exit;
#else
            if (OK > (status = DIGICERT_readFile(
                fullpath, &certDesc.pKeyBlob, &certDesc.keyBlobLength)))
            {
                myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
                goto exit;
            }
#endif /* __ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__ */
        }
        else
        {
            goto loadtrustchain;
        }


        certificate.length = certDesc.certLength;
        certificate.data = certDesc.pCertificate;
        myPrintStringNL("dtls_initUpcallsAndCertStores::DIGICERT_readFile():: add Indentity Chain ", fullpath);

        if (OK > (status = CERT_STORE_addIdentityWithCertificateChain(
            pClientSslCertStore, &certificate, 1, certDesc.pKeyBlob, certDesc.keyBlobLength)))
        {
            myPrintError("dtls_initUpcallsAndCertStores::CERT_STORE_addIdentityWithCertificateChain::status:  ", status);
            goto exit;
        }

        /* callback */
        /* tln_issue SSL_sslSettings()->funcPtrMutualAuthCertificateVerify = SSL_Client_mutualAuthCertVerify; */

        FREE(certDesc.pCertificate); certDesc.pCertificate = 0;
        FREE(certDesc.pKeyBlob); certDesc.pKeyBlob = 0;
#if (defined(__ENABLE_DIGICERT_TAP__))
        if (pBlob)
        {
            DIGI_FREE((void **)&pBlob);
        }
#endif
    }
#endif

loadtrustchain :
  /* Override the index 0 entry with  dtls_c_ServerCert */
   if ((dtls_c_ServerCert != NULL) && (COUNTOF(gDtlsRootCerts) > 0))
   {
   	  gDtlsRootCerts[0].fileName = dtls_c_ServerCert;
   }

   for (i = 0 ; i < COUNTOF(gDtlsRootCerts); ++i)
	{
		if (OK > (status = DIGICERT_readFile(SSL_CERT_UTILS_getFullPath(dtls_c_KeyStore, gDtlsRootCerts[i].fileName, &fullpath),
				&gDtlsRootCerts[i].certData, &gDtlsRootCerts[i].certLength)))
		{
			myPrintStringError("dtls_initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
			goto exit;
		}
		myPrintStringNL("dtls_initUpcallsAndCertStores::DIGICERT_readFile():: loading Trust Chain ", fullpath);

		if (OK > (status = CERT_STORE_addTrustPoint(pClientSslCertStore, gDtlsRootCerts[i].certData, gDtlsRootCerts[i].certLength)))
		{
			myPrintError("dtls_initUpcallsAndCertStores::CERT_STORE_addTrustPoint::status:  ", status);
			goto exit;
		}
	}
	exit:

	if (fullpath)
		FREE(fullpath);

#ifdef __ENABLE_DIGICERT_TAP__
    CRYPTO_uninitAsymmetricKey(&asymKey, NULL);
#endif

    if (pw)
    {
        DIGI_MEMSET(pw, 0, pwLen);
        DIGI_FREE ((void**)&pw);
    }

    if (pKeyBlob)
        DIGI_FREE ((void**)&pKeyBlob);

	FREE(certDesc.pCertificate); certDesc.pCertificate = 0;
	FREE(certDesc.pKeyBlob); certDesc.pKeyBlob = 0;

    for (i = 0 ; i < COUNTOF(gDtlsRootCerts); ++i)
    {
        FREE(gDtlsRootCerts[i].certData);
    }

	return status;
}

static int
dtls_uninitUpcallsAndCertStores()
{
    MSTATUS status = OK;

#if (defined(__ENABLE_DIGICERT_TAP__))
    TAP_ErrorContext *pErrContext = NULL;
    TAP_uninit(pErrContext);
    if (NULL != dtls_c_tap_configFile)
    {
        DIGI_FREE((void **)&dtls_c_tap_configFile);
    }
#endif
    CERT_STORE_releaseStore(&pClientSslCertStore);

	 if (NULL != dtls_c_ServerIpAddr)
	 {
		 FREE(dtls_c_ServerIpAddr);
	 }
	 if (NULL != dtls_c_ServerName)
	 {
		 FREE(dtls_c_ServerName);
	 }
	 if (NULL != dtls_c_KeyStore)
	 {
		 FREE(dtls_c_KeyStore);
	 }
	 if (NULL != dtls_c_PageName)
	 {
		 FREE(dtls_c_PageName);
	 }
	 if (NULL != dtls_c_ServerCert)
	 {
		 FREE(dtls_c_ServerCert);
	 }
	 if (NULL != dtls_c_ClientCert)
	 {
		 FREE(dtls_c_ClientCert);
	 }
	 if (NULL != dtls_c_ClientBlob)
	 {
		 FREE(dtls_c_ClientBlob);
	 }
#if defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
	if (NULL != dtls_c_EarlyData)
    {
        (void) DIGI_FREE((void **)&dtls_c_EarlyData);
    }
#endif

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
DTLS_CLIENTEXAMPLE_getArgs(int argc, char *argv[])
{
	sbyte4 status = 0;
	int i;
	char *temp;

	int ipSet=0, portSet=0, serverNameSet=0, keyStoreSet=0, dtlsVersionSet=0,
		pageNameSet=0, serverCertSet=0, clientCertSet=0, clientBlobSet=0;

#if (defined(__ENABLE_DIGICERT_TAP__))
    int keySourceSet=0;
    int tapConfigFileSet = 0;
#endif

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
/*	myPrintIntNL("Argc= ", argc);
    for (i = 0; i < argc; i++) 
    {
        myPrintInt("Argv[", i);
        myPrintStringNL("]= ", argv[i]);
    }*/
#endif

	dtls_c_getArgs_called++;
	for (i = 1; i < argc; i++)
	{
		if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_ip") == 0)
		{
			if (++i < argc)
			{
				dtls_setStringParameter(&dtls_c_ServerIpAddr, argv[i]);
				ipSet = 1;
			}
			continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_port") == 0)
		{
			if (++i < argc)
			{
				temp = argv[i];
				dtls_c_ServerPort = (unsigned short) DIGI_ATOL((const sbyte *)temp, NULL);
				portSet = 1;
			}
			continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_servername") == 0)
		{
				if (++i < argc)
				{
					dtls_setStringParameter(&dtls_c_ServerName, argv[i]);
					serverNameSet = 1;
				}
				continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_certpath") == 0)
		{
			{
				if (++i < argc)
				{
					dtls_setStringParameter(&dtls_c_KeyStore, argv[i]);
					keyStoreSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_dtlsversion") == 0)
		{
				if (++i < argc)
				{
					temp = argv[i];
					dtls_c_DtlsVersion = (unsigned short) DIGI_ATOL((const sbyte *)temp, NULL);
					dtlsVersionSet = 1;
				}
				continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_pagename") == 0)
		{
			{
				if (++i < argc)
				{
					dtls_setStringParameter(&dtls_c_PageName, argv[i]);
					pageNameSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_server_cert") == 0)
		{
			{
				if (++i < argc)
				{
					dtls_setStringParameter(&dtls_c_ServerCert, argv[i]);
					serverCertSet = 1;
				}
				continue;
			}
		}
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_client_cert") == 0)
        {
            {
                if (++i < argc)
                {
                    dtls_setStringParameter(&dtls_c_ClientCert, argv[i]);
                    clientCertSet = 1;
                }
                continue;
            }
        }
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_client_keyblob") == 0)
        {
            {
                if (++i < argc)
                {
                    dtls_setStringParameter(&dtls_c_ClientBlob, argv[i]);
                    clientBlobSet = 1;
                }
                continue;
            }
        }
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_client_cert_cb") == 0)
        {
            {
                if (++i < argc)
                {
                    unsigned short value = 0;
                    temp = argv[i];
                    value =  (unsigned short) DIGI_ATOL((const sbyte *)temp, NULL);
                    if (0 == value)
                    {
                        dtls_c_ClientCertCb = 0;
                    }
                    else
                    {
                        dtls_c_ClientCertCb = 1;
                    }
                }
                continue;
            }
        }
#if (defined(__ENABLE_DIGICERT_TAP__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_tap_keysource") == 0)
        {
            if (++i < argc)
            {
                setStringParameter((char**)&dtls_c_tap_keySource, argv[i]);
                keySourceSet = 1;
            }
            continue;
        }
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_tap_config_file") == 0)
        {
            {
                if (++i < argc)
                {
                    setStringParameter(&dtls_c_tap_configFile, argv[i]);
                    tapConfigFileSet = 1;
                }
                continue;
            }
        }
#endif
#if (defined(__ENABLE_DIGICERT_TLS13__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_key_update") == 0)
        {
            {
                if (++i < argc)
                {
                    dtls_c_key_update = (unsigned short) DIGI_ATOL((const sbyte *)argv[i], NULL);
                }
                continue;
            }
        }
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_new_session_ticket") == 0)
        {
            {
                if (++i < argc)
                {
                    dtls_c_new_ticket = (unsigned short) DIGI_ATOL((const sbyte *)argv[i], NULL);
                }
                continue;
            }
        }
#if (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-dtls_c_early_data") == 0)
        {
            {
                if (++i < argc)
                {
                    dtls_setStringParameter((char **)&dtls_c_EarlyData, argv[i]);
                }
                continue;
            }
        }
#endif
#endif
#endif /* __ENABLE_DIGICERT_TLS13__ */
	}

	/*Set defaults if nothing entered from command line*/
	if (!ipSet)
	{
		dtls_setStringParameter(&dtls_c_ServerIpAddr, DTLS_C_DEF_IP);
	}
	if (!portSet)
	{
		dtls_c_ServerPort = DTLS_C_DEF_PORT;
	}
	if (!serverNameSet)
	{
		dtls_setStringParameter(&dtls_c_ServerName, DTLS_C_DEF_SERVERNAME);
	}
	if (!keyStoreSet)
	{
		dtls_setStringParameter(&dtls_c_KeyStore, DTLS_C_DEF_KEYSTORE);
	}
	if (!dtlsVersionSet)
	{
		dtls_c_DtlsVersion = DTLS_C_DEF_DTLSVERSION;
	}
	if (!pageNameSet)
	{
		dtls_setStringParameter(&dtls_c_PageName, DTLS_C_DEF_PAGENAME);
	}
	if (!serverCertSet)
	{
		dtls_setStringParameter(&dtls_c_ServerCert, DTLS_C_DEF_SERVERCERT);
	}
	if (!clientCertSet)
	{
		dtls_setStringParameter(&dtls_c_ClientCert, DTLS_C_DEF_CLIENTCERT);
	}
	if (!clientBlobSet)
	{
		dtls_setStringParameter(&dtls_c_ClientBlob, DTLS_C_DEF_CLIENTBLOB);
	}

#if (defined(__ENABLE_DIGICERT_TAP__))
    if (!keySourceSet)
    {
        setStringParameter((char**)&dtls_c_tap_keySource, DEF_TAP_KEYSOURCE);
    }
    if (!tapConfigFileSet)
    {
        setStringParameter(&dtls_c_tap_configFile, TPM2_CONFIGURATION_FILE);
    }
    if(DIGI_STRCMP((const sbyte *)dtls_c_tap_keySource, (const sbyte *)"TPM2") == 0)
    {
        dtls_c_TapProvider = TAP_PROVIDER_TPM2;
    }
    else if(DIGI_STRCMP((const sbyte *)dtls_c_tap_keySource, (const sbyte *)"PKCS11") == 0)
    {
        dtls_c_TapProvider = TAP_PROVIDER_PKCS11;
    }
    else
    {
        status = ERR_TAP_NO_PROVIDERS_AVAILABLE;
    }
#endif

	return status;
}

#if defined(__ENABLE_DIGICERT_SSL_HEARTBEAT_RFC_6520__)
sbyte4 heartbeatCallback(sbyte4 connectionInstance, sbyte4 status, ubyte heartbeatType)
{
    MOC_UNUSED(connectionInstance);
    MOC_UNUSED(heartbeatType);

    return status;
}
#endif

#if defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__)
/* Reads a certificate in der format and key in pem formart */
static MSTATUS myClientCert(sbyte4 connInstance,
                           SizedBuffer **ppRetCert, ubyte4 *pRetNumCerts,
                           ubyte **ppRetKeyBlob, ubyte4 *pRetKeyBlobLen,
                           ubyte **ppRetCACert, ubyte4 *pRetNumCACerts)
{
    char * fullpath = NULL;
    MSTATUS status = OK;
    SizedBuffer certificate;
    hwAccelDescr hwAccelCtx = 0;

    if (OK > (status = (MSTATUS)HARDWARE_ACCEL_OPEN_CHANNEL(MOCANA_SSL, &hwAccelCtx)))
    {
        goto exit;
    }

    if( dtls_c_ClientCert )
    {
        if (OK > (status = DIGICERT_readFile(SSL_CERT_UTILS_getFullPath(dtls_c_KeyStore, dtls_c_ClientCert, &fullpath),
                &certificate.data, &certificate.length)))
        {
            myPrintStringError("dtls_initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
            goto exit;
        }
        *pRetNumCerts = 1;
        **ppRetCert = certificate;

        printf("dtls_c_ClientBlob is %s\n", SSL_CERT_UTILS_getFullPath(dtls_c_KeyStore, dtls_c_ClientBlob, &fullpath));
        if(NULL != fullpath)
        {
#ifdef __ENABLE_DIGICERT_TAP__
            if (OK != (status = DTLS_EXAMPLE_TAPInit(dtls_c_tap_configFile,
                                                    &g_pTapEntityCred,
                                                    &g_pTapKeyCred)))
            {
                DEBUG_ERROR(DEBUG_SSL_EXAMPLE,"DTLS_EXAMPLE_TAPInit failed. status = %d\n", status);
                goto exit;
            }

            if (OK > (status = CRYPTO_INTERFACE_registerTapCtxCallback((void *)&DTLS_EXAMPLE_getTapContext)))
                goto exit;
#endif
#if (defined(__ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__))

            AsymmetricKey asymKey;
            ubyte4 contentsLen;
            ubyte *pContents = NULL;
            ubyte *pKeyBlob = NULL;
            ubyte4 keyBlobLength = 0;
            ubyte* pw = NULL;
            ubyte4 pwLen = 0;

            /* Key file can be either in PEM or DER format */
            if (OK > (status = DIGICERT_readFile(fullpath,
                &pContents, &contentsLen)))
            {
                myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
                goto exit;
            }

            status = CRYPTO_initAsymmetricKey (&asymKey);
            if (OK != status)
                goto exit1;

            status = CRYPTO_deserializeAsymKey (
                pContents, contentsLen, NULL, &asymKey);
            if (OK != status)
            {
                /* Convert the PEM to DER before calling PKCS8 function */
                if ( OK > (status = CA_MGMT_decodeCertificate( pContents, contentsLen,
                                                                &pKeyBlob, &keyBlobLength)))
                {
                    goto exit1;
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
            status = CRYPTO_serializeAsymKey(&asymKey, mocanaBlobVersion2, ppRetKeyBlob, pRetKeyBlobLen);

exit1:
            if (pw)
                FREE(pw);
            if (pKeyBlob)
                FREE(pKeyBlob);
            if (pContents)
                FREE(pContents);
            CRYPTO_uninitAsymmetricKey(&asymKey, NULL);

            if (fullpath)
            {
                FREE((void *)fullpath);
            }
            if (OK != status)
                goto exit;
#else
            if (OK > (status = DIGICERT_readFile(
                fullpath, ppRetKeyBlob, pRetKeyBlobLen)))
            {
                myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
                goto exit;
            }
#endif /* __ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__ */

        }
    }

exit:
    return status;
}
#endif

/*------------------------------------------------------------------*/
extern int
DTLS_CLIENTEXAMPLE_main(void* dummy)
{
    /* connect to localhost:443 and perform a simple HTTP GET */
    sbyte4            connectionInstance = -1;
    sbyte4            ret;
    void             *pUdpDescr = NULL;
    MOC_IP_ADDRESS_S  serverIpAddress;
#if defined(__ENABLE_DIGICERT_DTLS_SRTP__) || defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__)
    ubyte4            sessionFlags = 0;
#endif
    sbyte4            i;
    peerDescr         myPeerDescr;
	MSTATUS           status = OK;

    MOC_IP_ADDRESS_S    srcAddr;
    ubyte2              srcPort;

#if defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__)
    ubyte requestTicket = 1;
    ubyte pskMode       = 1;
#endif

    if (dtls_c_getArgs_called == 0) {
		DTLS_CLIENTEXAMPLE_getArgs(0,NULL); /* Initialize parameters to default values */
	}
     gMocanaAppsRunning++;
#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
	myPrintNL("Entering DTLS_CLIENTEXAMPLE_main...");
	myPrintStringNL("dtls_c_ServerIpAddr: ", dtls_c_ServerIpAddr);
	myPrintIntNL("dtls_c_ServerPort: ", dtls_c_ServerPort);
	myPrintStringNL("dtls_c_ServerName: ", dtls_c_ServerName);
	myPrintStringNL("dtls_c_KeyStore: ", dtls_c_KeyStore);
	myPrintIntNL("dtls_c_DtlsVersion: ", dtls_c_DtlsVersion);
	myPrintStringNL("dtls_c_PageName: ", dtls_c_PageName);
	myPrintStringNL("dtls_c_ServerCert: ", dtls_c_ServerCert);
    myPrintStringNL("dtls_c_ClientCert: ", dtls_c_ClientCert);
    myPrintStringNL("dtls_c_ClientBlob: ", dtls_c_ClientBlob);
    myPrintIntNL("dtls_c_ClientCertCb: ", dtls_c_ClientCertCb);
#if (defined(__ENABLE_DIGICERT_TAP__))
    myPrintStringNL("dtls_c_tap_keySource: ", dtls_c_tap_keySource);
    myPrintStringNL("dtls_c_tap_configFile: ", dtls_c_tap_configFile);
#endif
#if (defined(__ENABLE_DIGICERT_TLS13__))
    myPrintIntNL("dtls_c_key_update: ", dtls_c_key_update);
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__))
    myPrintIntNL("dtls_c_new_session_ticket: ", dtls_c_new_ticket);
#endif
#if (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
    myPrintStringNL("dtls_c_early_data: ", dtls_c_EarlyData);
#endif
#endif
#endif

#ifdef __ENABLE_DIGICERT_IPV6__
    serverIpAddress.family = M_AF_INET;

#if defined(__RTOS_WIN32__) || defined(__RTOS_LINUX__)
    addressName = "::01" /* "fe80::216:76ff:febc:32c2" */ ;
    DIGI_NET_NAME_TO_IPADDR(&serverIpAddress, addressName);
    /* Be sure to set scope id correctly here !! */
    serverIpAddress.uin.addr6[4] = 4;
#else
    serverIpAddress.uin.addr6[0]=0;
    serverIpAddress.uin.addr6[1]=0;
    serverIpAddress.uin.addr6[2]=0;
    serverIpAddress.uin.addr6[3]=1;
    MIP_CONVERT_NBO(&serverIpAddress);
#endif

#else /* __ENABLE_DIGICERT_IPV6__ not defined */
     DIGI_NET_NAME_TO_IPADDR_NBO(MOC_AND2(serverIpAddress), (ubyte *)dtls_c_ServerIpAddr);
#endif

    /* initialize client */
#if defined(__ENABLE_DIGICERT_DTLS_EXAMPLE_INTEROP_TEST__)
    if (0 > (status = DTLS_init(1000, 1000)))
#else
    if (0 > (status = DTLS_init(0, 10)))
#endif
    {
		myPrintError("DTLS_init::status ", status);
        goto exit;
    }

    if (NULL == (pDtlsClientBuffer = MALLOC(UDP_BUFMAX)))
    {
        goto exit;
    }
    
	if(OK > (status = dtls_initUpcallsAndCertStores()))
	{
		myPrintError("dtls_initUpcallsAndCertStores::status ", status);
		goto exit;
	}

    if (0 > (status = TIMER_createTimer((void*)receiveTimerCallbackFunc, &receiveTimer)))
    {
		myPrintError("TIMER_createTimer::status ", status);
        goto exit;
    }

#ifdef __ENABLE_DIGICERT_IPV6__
	char tmp[80];
    DIGI_NET_IPADDR_TO_NAME(&serverIpAddress, (ubyte *)tmp);
    DEBUG_PRINT2(DEBUG_DTLS_EXAMPLE, (sbyte *)"serverIpAddress: ", tmp);
    DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte *)"");
#endif

    int k=0;
#if defined(__ENABLE_DIGICERT_DTLS_EXAMPLE_INTEROP_TEST__)
    for(k=0; k<1; k++)
#else
    for(k=0; k<2; k++)
#endif
    {

    	if (OK > (status = UDP_connect(&pUdpDescr, MOC_UDP_ANY_ADDR, MOC_UDP_ANY_PORT,
    			MOC_AND(serverIpAddress), dtls_c_ServerPort, TRUE)))
    	{
    		myPrintError("UDP_connect::status ", status);
    		goto exit;
    	}

    	if (OK > (status = UDP_getSrcPortAddr(pUdpDescr, &srcPort, &srcAddr)))
    	{
    		myPrintError("UDP_getSrcPortAddr::status ", status);
    		goto exit;
    	}

    	myPeerDescr.pUdpDescr = pUdpDescr;
    	myPeerDescr.srcAddr   = srcAddr;
    	myPeerDescr.srcPort   = srcPort;
    	myPeerDescr.peerAddr  = serverIpAddress;
    	myPeerDescr.peerPort  = dtls_c_ServerPort;

    	if(k ==0 )
    	{
    		if (OK > (status = connectionInstance = DTLS_connect(&myPeerDescr, 0,
    				NULL, NULL, (const sbyte*)dtls_c_ServerName, pClientSslCertStore)))
    		{
    			myPrintError("DTLS_connect::status ", status);
    			goto exit;
    		}
    	}
    	else
    	{
        	if (OK > (status = connectionInstance = DTLS_connect(&myPeerDescr,
    				sessionIdLen, sessionId, dtlsMasterSecret, (const sbyte *)dtls_c_ServerName, pClientSslCertStore)))
    		{
        		myPrintError("DTLS_connect::status ", status);
    			goto exit;
    		}
    	}

        if (OK > (status = DTLS_ioctl(connectionInstance, SSL_SET_VERSION, (void *)((uintptr)dtls_c_DtlsVersion))))
    	{
    		myPrintError("DTLS_ioctl::status ", status);
    		goto exit;
    	}

#if defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__)
        if (1 == dtls_c_new_ticket)
        {
            if (OK > DTLS_ioctl(connectionInstance, SSL_REQUEST_SESSION_TICKET, &requestTicket))
            {
                myPrintError("DTLS_ioctl::status ", status);
                goto exit;
            }

            if (OK > SSL_setClientSavePSKCallback(connectionInstance, &SSL_CLIENT_savePSKCallback))
            {
                myPrintError("SSL_setClientSavePSKCallback::status ", status);
                goto exit;
            }

            if (OK > SSL_CLIENT_setRetrievePSKCallback(connectionInstance, &myGetPSKCallback))
            {
                myPrintError("SSL_CLIENT_setRetrievePSKCallback::status ", status);
                goto exit;
            }

            if (OK > DTLS_setServerNameIndication(connectionInstance, dtls_c_ServerName))
            {
                myPrintError("DTLS_setServerNameIndication::status ", status);
                goto exit;
            }

            if (OK > DTLS_ioctl(connectionInstance, SSL_PSK_KEY_EXCHANGE_MODE, &pskMode/*psk_dhe_ke*/))
            {
                myPrintError("DTLS_ioctl::status ", status);
                goto exit;
            }

#if defined(__ENABLE_DIGICERT_TLS13_0RTT__)
            if (1 == k && NULL != dtls_c_EarlyData)
            {
                if (OK > DTLS_setEarlyData(connectionInstance, (ubyte*)dtls_c_EarlyData, DIGI_STRLEN((sbyte*)dtls_c_EarlyData)))
                    goto exit;
            }
#endif /* __ENABLE_DIGICERT_TLS13_0RTT__ */
        }
#endif
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__
#if 1
        DTLS_getSessionFlags(connectionInstance, &sessionFlags);
        DTLS_setSessionFlags(connectionInstance, SSL_FLAG_ENABLE_POST_HANDSHAKE_AUTH | sessionFlags);
#endif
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
#if defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__)
        /* If this is enabled cert and key are not loaded into cert Store;
         * Stack will invoke this callback to get the certificate and key
         */
        if (1 == dtls_c_ClientCertCb)
        {
            SSL_setClientCertCallback(connectionInstance, myClientCert);
        }
#endif

#ifdef __ENABLE_DIGICERT_DTLS_SRTP__
        ubyte             mki[3];

    	mki[0] = 2;
    	mki[1] = 0xff;
    	mki[2] = 0xfe;

    	/* set MKI */
    	if (OK > DTLS_ioctl( connectionInstance, DTLS_USE_SRTP, (void *)mki))
    		goto exit;

    	/* enable SRTP: allow sending of SRTP data */
    	if (OK <= DTLS_getSessionFlags(connectionInstance, &sessionFlags))
    		DTLS_setSessionFlags(connectionInstance, DTLS_FLAG_ENABLE_SRTP_DATA_SEND | sessionFlags);
#endif

    	/* send SSL client hello */
    	if (OK > (status = DTLS_start(connectionInstance)))
    	{
    		myPrintError("DTLS_start::status ", status);
    		goto exit;
    	}

    	printf("DTLS_CLIENTEXAMPLE_main:DTLS_LOOPBACK_EXAMPLE_simulateAsyncUDP::k: %d\n", k);
    	/* simulate upcall based TCP/IP stack */
    	if (OK > (status = DTLS_LOOPBACK_EXAMPLE_simulateAsyncUDP(&myPeerDescr, connectionInstance)))
    	{
    		myPrintError("DTLS_LOOPBACK_EXAMPLE_simulateAsyncUDP::status ", status);
#if !defined(__ENABLE_DIGICERT_DTLS_EXAMPLE_INTEROP_REHANDSHAKE_TEST__)
    		goto exit;
#endif
    	}

        DTLS_closeConnection(connectionInstance);
    	printf("DTLS_CLIENTEXAMPLE_main:UDP_unbind\n");
    	if (pUdpDescr != NULL)
    	{
    		UDP_unbind(&pUdpDescr);
    		pUdpDescr = NULL;
    	}
#if !defined(__ENABLE_DIGICERT_DTLS_EXAMPLE_INTEROP_TEST__)
    	RTOS_sleepMS(1000);
#endif
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13__))
        if (1 == dtls_c_new_ticket)
        {
            exitLoop = 0;
        }
#endif
#if defined(__ENABLE_DIGICERT_TLS13__)
        if (252 == dtls_c_DtlsVersion)
        {
            if (dtls_c_PageName)
                FREE(dtls_c_PageName);
            dtls_setStringParameter(&dtls_c_PageName, "quit");
        }
#endif
    }

     /* if DTLS 1.3, skip testing session ID resumption. */
    if (252 == dtls_c_DtlsVersion)
        goto exit;

#if !defined(__ENABLE_DIGICERT_DTLS_EXAMPLE_INTEROP_TEST__)
    printf("DTLS_CLIENTEXAMPLE_main:resuming connection.\n");
    /* resume session now */
    if (OK > (status = UDP_connect(&pUdpDescr, MOC_UDP_ANY_ADDR, MOC_UDP_ANY_PORT,
			MOC_AND(serverIpAddress), dtls_c_ServerPort, TRUE)))
    {
		myPrintError("UDP_connect::status ", status);
        goto exit;
    }

    if (OK > (status = UDP_getSrcPortAddr(pUdpDescr, &srcPort, &srcAddr)))
    {
		myPrintError("UDP_getSrcPortAddr::status ", status);
        goto exit;
    }

    myPeerDescr.pUdpDescr = pUdpDescr;
    myPeerDescr.srcAddr   = srcAddr;
    myPeerDescr.srcPort   = srcPort;
    myPeerDescr.peerAddr  = serverIpAddress;
    myPeerDescr.peerPort  = dtls_c_ServerPort;

    if (OK > (status = connectionInstance = DTLS_connect(&myPeerDescr,
    	sessionIdLen, sessionId, dtlsMasterSecret, (const sbyte *)dtls_c_ServerName, pClientSslCertStore)))
    {
		myPrintError("DTLS_connect::status ", status);
        goto exit;
    }

    if (OK > (status = DTLS_ioctl(connectionInstance, SSL_SET_VERSION, (void *)((uintptr)dtls_c_DtlsVersion))))
	{
		myPrintError("DTLS_ioctl::status ", status);
		goto exit;
	}

   /* send SSL client hello */
    if (OK > (status = DTLS_start(connectionInstance)))
    {
		myPrintError("DTLS_start::status ", status);
        goto exit;
    }

    /* simulate upcall based TCP/IP stack */
    if (OK > (status = DTLS_LOOPBACK_EXAMPLE_simulateAsyncUDP(&myPeerDescr, connectionInstance)))
    {
		myPrintError("DTLS_LOOPBACK_EXAMPLE_simulateAsyncUDP::status ", status);
		goto exit;
    }

    DTLS_closeConnection(connectionInstance);

	if (pUdpDescr != NULL)
	{
		UDP_unbind(&pUdpDescr);
		pUdpDescr = NULL;
	}

    for (i = 0; i < 5; i++)
    {
    	printf("DTLS_CLIENTEXAMPLE_main: resuming connection again (%d).\n", i + 3);
        if(4 == i)
        {
            if (dtls_c_PageName)
                FREE(dtls_c_PageName);
            dtls_setStringParameter(&dtls_c_PageName, "quit");
        }

    	/* resume session now */
    	if (OK > (ret = UDP_connect(&pUdpDescr, MOC_UDP_ANY_ADDR, MOC_UDP_ANY_PORT,
    			MOC_AND(serverIpAddress), dtls_c_ServerPort, TRUE)))
    	{
    		myPrintError("UDP_connect::status ", status);
    		goto exit;
    	}

    	if (OK > (ret = UDP_getSrcPortAddr(pUdpDescr, &srcPort, &srcAddr)))
    	{
    		myPrintError("UDP_getSrcPortAddr::status ", status);
    		goto exit;
    	}

    	myPeerDescr.pUdpDescr = pUdpDescr;
    	myPeerDescr.srcAddr   = srcAddr;
    	myPeerDescr.srcPort   = srcPort;
    	myPeerDescr.peerAddr  = serverIpAddress;
    	myPeerDescr.peerPort  = dtls_c_ServerPort;

    	if (OK > (ret =connectionInstance = DTLS_connect(&myPeerDescr,
    			sessionIdLen, sessionId, dtlsMasterSecret, (const sbyte *)dtls_c_ServerName, pClientSslCertStore)))
    	{
    		goto exit;
    	}

        if (OK > (status = DTLS_ioctl(connectionInstance, SSL_SET_VERSION, (void *)((uintptr)dtls_c_DtlsVersion))))
    	{
    		myPrintError("DTLS_ioctl::status ", status);
    		goto exit;
    	}

    	/* send SSL client hello */
    	if (OK > (ret = DTLS_start(connectionInstance)))
    	{
    		myPrintError("DTLS_ioctl::status ", ret);
    		goto exit;
    	}

    	/* simulate upcall based TCP/IP stack */
    	if (OK > (status = DTLS_LOOPBACK_EXAMPLE_simulateAsyncUDP(&myPeerDescr, connectionInstance)))
    	{
    		myPrintError("DTLS_LOOPBACK_EXAMPLE_simulateAsyncUDP::status ", status);
    		goto exit;
    	}

        DTLS_closeConnection(connectionInstance);
    	if (pUdpDescr != NULL)
    	{
    		UDP_unbind(&pUdpDescr);
    		pUdpDescr = NULL;
    	}

    }

#endif

exit:
    if (0 > status)
    {
		myPrintError("DTLS_CLIENTEXAMPLE_main: return error: ", status);
    }

    if (NULL != receiveTimer)
    {
        TIMER_destroyTimerEx(receiveTimer,NULL);
    }

    if (pUdpDescr != NULL)
    {
        UDP_unbind(&pUdpDescr);
        pUdpDescr = NULL;
    }

    dtls_uninitUpcallsAndCertStores();
    DTLS_shutdown();
    FREE(pDtlsClientBuffer);

#if defined(__ENABLE_DIGICERT_TAP__)
    /* Free module list */
    status = TAP_freeModuleList(&g_moduleList);
    if (OK != status)
        myPrintStatus("TAP_freeModuleList : %d", status);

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


#if !defined(__ENABLE_DIGICERT_DTLS_EXAMPLE_INTEROP_TEST__)
    /* in your design, you will want to wait for upper layer to signal it's dead */
    RTOS_sleepMS(2000);
#endif

    ret = DTLS_releaseTables();
    gMocanaAppsRunning--;

#if (defined(__ENABLE_DIGICERT_TAP__))
    if (NULL != dtls_c_tap_configFile)
    {
        DIGI_FREE((void **)&dtls_c_tap_configFile);
    }
    if (dtls_c_tap_keySource != NULL) {
        FREE(dtls_c_tap_keySource);
        dtls_c_tap_keySource = NULL;
    }
#endif

#if (defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__))
    freePSKList();
#endif

	myPrintIntNL("DTLS_CLIENTEXAMPLE_main: ret: ", ret);
	myPrintIntNL("DTLS_CLIENTEXAMPLE_main: status: ", status);

	return status;
}

#endif
#endif
