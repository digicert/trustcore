/*
 * ssl_example_async_client.c
 *
 * Implementation of an asynchronous SSL client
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

#if defined(__ENABLE_DIGICERT_SSL_CLIENT_EXAMPLE__) && !defined(__ENABLE_DIGICERT_SSL_SERVER_EXAMPLE__)
#if (defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__) && !defined(__ENABLE_DIGICERT_EAP_PEER__) && !defined(__ENABLE_DIGICERT_EAP_AUTH__))
#if (defined(__ENABLE_DIGICERT_EXAMPLES__) || defined(__ENABLE_DIGICERT_BIN_EXAMPLES__))

#include "../common/mtypes.h"
#include "../common/mocana.h"
#include "../common/mdefs.h"
#include "../common/merrors.h"
#include "../common/mrtos.h"
#include "../common/mtcp.h"
#include "../common/random.h"
#include "../common/debug_console.h"
#include "../crypto/ca_mgmt.h"
#include "../common/sizedbuffer.h"
#include "../ssl/ssl.h"
#include "../crypto/cert_store.h"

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

/*------------------------------------------------------------------*/
/* Hard coded parameter defaults.                                   */
/*------------------------------------------------------------------*/
#define DEBUG_SSL_LOOPBACK_EXAMPLE 		(1)
#define MAX_TRANSMIT_COUNT 				(4)
#define DEFAULT_KEYSTORE_DIRECTIORY 	"./keystore"
#define PAGENAME_A						"a"
#define PAGENAME_Q						"q"
#define SSLC_DEF_IP             		"127.0.0.1"
//#define SSLC_DEF_PORT           		SSL_DEFAULT_TCPIP_PORT
#define SSLC_DEF_PORT           		(1440)
#define SSLC_DEF_SERVERNAME     		"ssltest.mocana.com"
#define SSLC_DEF_KEYSTORE				DEFAULT_KEYSTORE_DIRECTIORY
#define SSLC_DEF_PAGENAME       		PAGENAME_A
#define SSLC_DEF_SERVERCERT     		"RSACertCA.der"
#define SSLC_DEF_CLIENTCERT             "ClientRSACert.der"
#if (defined(__ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__))
#define SSLC_DEF_SERVERBLOB             "RSACertCAKey.pem"
#else
#define SSLC_DEF_SERVERBLOB     		"RSACertCAKey.dat"
#endif
#if (defined(__ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__))
#define SSLC_DEF_CLIENTBLOB             "ClientRSACertKey.pem"
#else
#define SSLC_DEF_CLIENTBLOB     		"ClientRSACertKey.dat"
#endif
/*------------------------------------------------------------------*/
/* Parameters filled in from args (or elsewhere)                    */
/*------------------------------------------------------------------*/
static char * 		   sslc_ServerIpAddr   = NULL;
static unsigned short  sslc_ServerPort     = SSLC_DEF_PORT;
static char * 		   sslc_ServerName     = NULL;
static char * 		   sslc_KeyStore       = NULL;
static char * 		   sslc_PageName       = SSLC_DEF_PAGENAME;
static char * 		   sslc_ServerCert     = NULL;
static char * 		   sslc_ServerBlob     = NULL;
static char * 		   sslc_ClientCert     = NULL;
static char * 		   sslc_ClientBlob     = NULL;
static intBoolean      sslc_getArgs_called = 0;
#if (defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__))
static intBoolean      sslc_useExternalPsk = 0;
#if defined(__ENABLE_DIGICERT_TLS13_0RTT__)
static sbyte*          sslc_EarlyData          = NULL;
#endif /* __ENABLE_DIGICERT_TLS13_0RTT__ */
tls13PSK*              g_pPSK                  = NULL;
ubyte*                 g_pServerInfo           = NULL;
void*                  g_pUserData             = NULL;
static int             count                   = 0;
#endif

/*------------------------------------------------------------------*/
/* Forward Function Declarations                                    */
/*------------------------------------------------------------------*/
extern sbyte4 SSL_CLIENTEXAMPLE_getArgs(int argc, char *argv[]);
extern int    SSL_CLIENTEXAMPLE_main(void* dummy);

/*------------------------------------------------------------------*/

#define LINE_SIZE                       (1000)
#define MAX_SSL_CONNECTIONS_ALLOWED     (10)
#define MAX_PSK_FILE_LEN                256

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_TLS13_PSK__)

static tls13PSK externalPsk = {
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
    .pskTLS13IdentityLength = sizeof("External TLS 1.3 PSK"),
    .obfuscatedTicketAge = 0,
    .hashAlgo = TLS_SHA256,
    .startTime = { 0 },
    .maxEarlyDataSize = 10000,
    .pSelectedTlsVersion = (SSL3_MAJORVERSION << 8) | TLS13_MINORVERSION,
    .selectedCipherSuiteId = 0x1301
};

#endif /* __ENABLE_DIGICERT_TLS13_PSK__ */


#if defined(WIN32)
extern BOOL WINAPI HandlerRoutine(DWORD dw)
{
    return TRUE;
}
#endif

#define myPrintNL(a) { \
	DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE, (sbyte*)a); }
#define myPrintInt(a,b) { \
	DEBUG_PRINTSTR1INT1(DEBUG_SSL_EXAMPLE, (sbyte*)a, b); }
#define myPrintIntNL(a,b) { \
	DEBUG_PRINTSTR1INT1(DEBUG_SSL_EXAMPLE, \
	(sbyte*)a, b); DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE, (sbyte*)""); }
#define myPrintStringNL(a,b) { \
	DEBUG_PRINT2(DEBUG_SSL_EXAMPLE, (sbyte*)a, \
	(sbyte*)b); DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE, (sbyte*)""); }
#define myPrintError(a,b) { \
	DEBUG_PRINT(DEBUG_SSL_EXAMPLE, (sbyte*)"----------------> ERROR::"); \
	DEBUG_ERROR(DEBUG_SSL_EXAMPLE, a, b); }
#define myPrintStringError(a,b) { \
	DEBUG_PRINT(DEBUG_DTLS_EXAMPLE, (sbyte*)"----------------> ERROR::"); \
	DEBUG_PRINT2(DEBUG_DTLS_EXAMPLE, a, b); \
	DEBUG_PRINTNL(DEBUG_DTLS_EXAMPLE, (sbyte*)""); }

static RootCertInfo gRootCerts[] =
{
		{kRSACertIdx, SSLC_DEF_SERVERCERT, 0, 0 }
};

static certStorePtr pSslCertStore;

/*------------------------------------------------------------------*/
#if (defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__))

static tls13PSKList *g_pTls13PSKList = NULL;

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
        for (; (sbyte4) i < count; i++)
        {
            status = DIGI_CALLOC((void **) ppCur, 1, sizeof(tls13PSKList));
            if (OK != status)
            {
                goto exit;
            }

            sprintf((char *) pPskFile, "client%d.psk", i);

            status = DIGICERT_readFile(
                (char *) pPskFile, &((*ppCur)->pPskData), &((*ppCur)->pskDataLen));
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
    }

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

    status = DIGICERT_writeFile((char *) pPskFile, pPsk, pskLen);
    if (OK != status)
    {
        goto exit;
    }

    count++;

exit:

    return status;
}
#endif

static sbyte4
SSL_EXAMPLE_sendMessage(sbyte4 connectionInstance, sbyte *pBuffer, sbyte4 bufSize)
{
    sbyte4  numBytesSent = 0;
    sbyte4  retBytesSent;
    sbyte4  status = 0;

    while ((0 <= status) && (numBytesSent < bufSize))
    {
        if (0 > (status = SSL_ASYNC_sendMessage(connectionInstance, numBytesSent + pBuffer, bufSize - numBytesSent, &retBytesSent)))
            break;

        numBytesSent = numBytesSent + retBytesSent;

        while (0 < (status = SSL_ASYNC_sendMessagePending(connectionInstance)));
    }

    return status;
}

/*------------------------------------------------------------------*/

static void
receiveClientUpCall(sbyte4 connectionInstance, ubyte *pData, ubyte4 dataLen)
{
    /* this is a really dumb down example, but still a good proof of concept */
    if (0 < dataLen)
    {
        ubyte4 i;

        printf(">>>> TLS client received %d bytes on connId = %d.\n", dataLen, connectionInstance);

        for (i = 0; i < dataLen; i++)
        {
            if (0x00 == (i % 0x10))
                printf("%04x: ", i);

            printf("%02x ", ((pData[i]) & 0xff));

            if ((0x0f == (i % 0x10)) && ((i + 1) != dataLen))
                DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE, (sbyte *)"");
        }
        DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE, (sbyte *)"");
    }
}

/*------------------------------------------------------------------*/

static sbyte4
openStateClientUpcall(sbyte4 connectionInstance, sbyte4 isRehandshake)
{
    sbyte   buffer[38];
    sbyte4  ret = 0;

    if (!isRehandshake)
    {
        DEBUG_PRINTSTR1INT1(DEBUG_SSL_EXAMPLE,
        	(sbyte *)"openStateClientUpcall:"
        	" secure connection established! connectionInstance =", connectionInstance);
        DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE, (sbyte *)"");

        sprintf((char *)buffer, "GET /%s HTTP/1.0\r\n\r\n", sslc_PageName);

        if (0 > (ret = SSL_EXAMPLE_sendMessage(connectionInstance, buffer, DIGI_STRLEN(buffer))))
        {
    		myPrintError("openStateClientUpcall::ret ", ret);
        }
    }
    return ret;
}

/*------------------------------------------------------------------*/

static void
startTimerClientUpcall(sbyte4 connectionInstance, ubyte4 msTimerExpire, sbyte4 future)
{
}

/*------------------------------------------------------------------*/

static sbyte4
SSL_LOOPBACK_EXAMPLE_simulateAsyncTCP(TCP_SOCKET socketClient, sbyte4 connectionInstance)
{
    ubyte   tcpBuffer[5000];
    ubyte4  numBytes = 5000;
    sbyte4  status = OK;

    while (1)
    {
        ubyte4 nRet;

        while (0 < (status = SSL_ASYNC_sendMessagePending(connectionInstance)));

        if (0 > status)
            break;

        if (OK > (status = TCP_READ_AVL(socketClient, (sbyte *)tcpBuffer, numBytes, &nRet, 30000)))
            break;

        if (OK > (status = SSL_ASYNC_recvMessage(connectionInstance, tcpBuffer, nRet)))
            break;
    }

    if ((0 > status) && (ERR_TCP_READ_TIMEOUT != status) && (ERR_TCP_SOCKET_CLOSED != status))
    {
		myPrintError("SSL_LOOPBACK_EXAMPLE_simulateAsyncTCP::status ", status);
    }
    else
    {
        status = OK;
    }
    return status;
}

/*------------------------------------------------------------------*/
static sbyte4
initUpcallsAndCertStores()
{
	ubyte4 i;
	certDescriptor certDesc = {0};
	SizedBuffer certificate;
	MSTATUS status = OK;
	char * fullpath = NULL;

	/* change default settings here */
	SSL_sslSettings()->funcPtrClientOpenStateUpcall = openStateClientUpcall;
	SSL_sslSettings()->funcPtrClientReceiveUpcall   = receiveClientUpCall;
	SSL_sslSettings()->funcPtrClientStartTimer      = startTimerClientUpcall;

    SSL_CERT_UTILS_getFullPath(sslc_KeyStore, sslc_ClientCert, &fullpath);
    if(NULL != fullpath)
    {
	    if (OK > (status = DIGICERT_readFile(fullpath,
			    &certDesc.pCertificate, &certDesc.certLength)))
	    {
		    myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
		    goto exit;
	    }
    }

    SSL_CERT_UTILS_getFullPath(sslc_KeyStore, sslc_ClientBlob, &fullpath);
    if(NULL != fullpath)
    {
#if (defined(__ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__))
        AsymmetricKey asymKey;
        ubyte4 contentsLen;
        ubyte *pContents = NULL;

    /* Key file can be either in PEM or DER format */
        if (OK > (status = DIGICERT_readFile(fullpath,
            &pContents, &contentsLen)))
        {
            myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
            goto exit;
        }

        status = CRYPTO_initAsymmetricKey (&asymKey);
        if (OK != status)
            goto exit;

        status = CRYPTO_deserializeAsymKey (
                pContents, contentsLen, NULL, &asymKey);
        if (OK != status)
          goto exit;

        status = CRYPTO_serializeAsymKey(&asymKey, mocanaBlobVersion2, &certDesc.pKeyBlob, &certDesc.keyBlobLength);
        if (OK != status)
            goto exit;
#else

        if (OK > (status = DIGICERT_readFile(fullpath,
    		    &certDesc.pKeyBlob, &certDesc.keyBlobLength)))
        {
    	    myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
		    goto exit;
        }
#endif
    }
    if (OK > (status = CERT_STORE_createStore(&pSslCertStore)))
    {
		goto exit;
    }

    certificate.length = certDesc.certLength;
    certificate.data = certDesc.pCertificate;

    if (OK > (status = CERT_STORE_addIdentityWithCertificateChain(
    		pSslCertStore, &certificate, 1, certDesc.pKeyBlob, certDesc.keyBlobLength)))
    {
     	goto exit;
    }

    FREE(certDesc.pCertificate); certDesc.pCertificate = 0;
    FREE(certDesc.pKeyBlob); certDesc.pKeyBlob = 0;

    if (sslc_ServerCert)
    {
	    ubyte*	certData = NULL;
	    ubyte4	certLength = 0;
        SSL_CERT_UTILS_getFullPath(sslc_KeyStore, sslc_ServerCert, &fullpath);
        if(NULL != fullpath)
        {
	        if (OK > (status = DIGICERT_readFile(fullpath,
					       &certData, &certLength)))
		    {
		        myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
		        goto exit;
		    }

            if (OK > (status = CERT_STORE_addTrustPoint(pSslCertStore, certData, certLength)))
            {
                myPrintError("initUpcallsAndCertStores::CERT_STORE_addTrustPoint::status ", status);
            }

            if (certData)
            {
                DIGI_FREE((void **)&certData);
            }

            if (OK > status)
                goto exit;
        }
	}
    else
    {
        for (i = 0 ; i < COUNTOF(gRootCerts); ++i)
        {
            if (sslc_ServerCert && !strcmp(gRootCerts[i].fileName, sslc_ServerCert))
            continue; /* already done in previous step */

            SSL_CERT_UTILS_getFullPath(sslc_KeyStore, gRootCerts[i].fileName, &fullpath);
            if(NULL != fullpath)
            {
                if (OK > (status = DIGICERT_readFile(fullpath,
                    &gRootCerts[i].certData, &gRootCerts[i].certLength)))
                {
                    myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
                    goto exit;
                }
            }

            if (OK > (status = CERT_STORE_addTrustPoint(pSslCertStore, gRootCerts[i].certData, gRootCerts[i].certLength)))
            {
                myPrintError("initUpcallsAndCertStores::CERT_STORE_addTrustPoint::status ", status);
                goto exit;
            }
        }
    }

exit:
	if (fullpath)
		FREE(fullpath);

    FREE(certDesc.pCertificate); certDesc.pCertificate = 0;
    FREE(certDesc.pKeyBlob); certDesc.pKeyBlob = 0;
    return status;
}

static sbyte4
uninitUpcallsAndCertStores()
{
    MSTATUS status = OK;
   	if (OK > (status = SSL_CERT_UTILS_releaseCertificateInfos()))
   	{
		myPrintError("SSL_CERT_UTILS_releaseCertificateInfos::status ", status);
    	goto exit;
    }
   	if (OK > (status = CERT_STORE_releaseStore(&pSslCertStore)))
   	{
		myPrintError("CERT_STORE_releaseStore::status ", status);
    	goto exit;
    }

 exit:
	 if (NULL != sslc_ServerIpAddr) {
		 FREE(sslc_ServerIpAddr);
	 }
	 if (NULL != sslc_ServerName) {
		 FREE(sslc_ServerName);
	 }
	 if (NULL != sslc_KeyStore) {
		 FREE(sslc_KeyStore);
	 }
//	 if (NULL != sslc_PageName) {
//		 FREE(sslc_PageName);
//	 }
	 if (NULL != sslc_ServerCert) {
		 FREE(sslc_ServerCert);
	 }
	 if (NULL != sslc_ServerBlob) {
		 FREE(sslc_ServerBlob);
	 }
	 if (NULL != sslc_ClientCert) {
		 FREE(sslc_ClientCert);
	 }
	 if (NULL != sslc_ClientBlob) {
		 FREE(sslc_ClientBlob);
	 }
    return status;
}

static void
setStringParameter(char** param, char* value)
{
	*param = MALLOC((DIGI_STRLEN((const sbyte *)value))+1);
	DIGI_MEMCPY(*param, value, DIGI_STRLEN((const sbyte *)value));
	(*param)[DIGI_STRLEN((const sbyte *)value)] = '\0';
}

extern sbyte4
SSL_CLIENTEXAMPLE_getArgs(int argc, char *argv[])
{
	sbyte4 status = 0;
	int i;
	char *temp;

	int ipSet=0, portSet=0, serverNameSet=0, keyStoreSet=0,
		serverCertSet=0, serverBlobSet=0, clientCertSet=0, clientBlobSet=0;

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
//	myPrintIntNL("Argc= ", argc);
//	for (i = 0; i < argc; i++) {
//		myPrintInt("Argv[", i);
//		myPrintStringNL("]= ", argv[i]);
//	}
#endif

    if ((2 <= argc) && (('?' == argv[1][0]) || (('-' == argv[1][0]) && ('h' == argv[1][1]))))
    {
        //SSL_CLIENT_EXAMPLE_displayHelp(argv[0]);
        return -1;
    }

	sslc_getArgs_called++;
	for (i = 1; i < argc; i++)
	{
		if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_ip") == 0)
		{
			if (++i < argc)
			{
				setStringParameter(&sslc_ServerIpAddr, argv[i]);
				ipSet = 1;
			}
			continue;
		}
		if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_port") == 0)
		{
			if (++i < argc)
			{
				temp = argv[i];
				sslc_ServerPort = (unsigned short) DIGI_ATOL((const sbyte *)temp,NULL);
				portSet = 1;
			}
			continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_servername") == 0)
		{
			{
				if (++i < argc)
				{
					setStringParameter(&sslc_ServerName, argv[i]);
					serverNameSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_certpath") == 0)
		{
			{
				if (++i < argc)
				{
					setStringParameter(&sslc_KeyStore, argv[i]);
					keyStoreSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_server_cert") == 0)
		{
			{
				if (++i < argc)
				{
					setStringParameter(&sslc_ServerCert, argv[i]);
					serverCertSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_client_cert") == 0)
		{
			{
				if (++i < argc)
				{
					setStringParameter(&sslc_ClientCert, argv[i]);
					clientCertSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_client_keyblob") == 0)
		{
			{
				if (++i < argc)
				{
					setStringParameter(&sslc_ClientBlob, argv[i]);
					clientBlobSet = 1;
				}
				continue;
			}
		}
#if defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__)
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_external_psk") == 0)
        {
            {
                sslc_useExternalPsk = TRUE;
                continue;
            }
        }
#ifdef __ENABLE_DIGICERT_TLS13_0RTT__
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_early_data") == 0)
        {
            {
                if (++i < argc)
                {
                    setStringParameter((char **)&sslc_EarlyData, argv[i]);
                }
                continue;
            }
        }
#endif
#endif

	}

	/*Set defaults if nothing entered from command line*/
	if (!ipSet)
	{
		setStringParameter(&sslc_ServerIpAddr, SSLC_DEF_IP);
	}
	if (!portSet)
	{
		sslc_ServerPort = SSLC_DEF_PORT;
	}
	if (!serverNameSet)
	{
		setStringParameter(&sslc_ServerName, SSLC_DEF_SERVERNAME);
	}
	if (!keyStoreSet)
	{
		setStringParameter(&sslc_KeyStore, SSLC_DEF_KEYSTORE);
	}
	if (!serverCertSet)
	{
		setStringParameter(&sslc_ServerCert, SSLC_DEF_SERVERCERT);
	}
	if (!clientCertSet)
	{
		setStringParameter(&sslc_ClientCert, SSLC_DEF_CLIENTCERT);
	}
	if (!clientBlobSet)
	{
		setStringParameter(&sslc_ClientBlob, SSLC_DEF_CLIENTBLOB);
	}
	return status;
}

extern int
SSL_CLIENTEXAMPLE_main(void* dummy)
{
    MSTATUS			status;
    sbyte4          connectionInstance = -1;
    sbyte4          ret;
    TCP_SOCKET      mySocket = 0xffffffff;
    ubyte           sessionIdLen;
    ubyte           sessionId[SSL_MAXSESSIONIDSIZE];
    ubyte           masterSecret[SSL_MASTERSECRETSIZE];
    sbyte4 i;
#if defined(__ENABLE_DIGICERT_TLS13__)
	ubyte pskMode       = 1;
	ubyte requestTicket = 1;
#endif

	if (sslc_getArgs_called == 0) {
		SSL_CLIENTEXAMPLE_getArgs(0,NULL); /* Initialize parameters to default values */
	}

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
	myPrintNL("Entering SSL_CLIENTEXAMPLE_main...");
	myPrintStringNL("sslc_ServerIpAddr: ", sslc_ServerIpAddr);
	myPrintIntNL("sslc_ServerPort: ", sslc_ServerPort);
	myPrintStringNL("sslc_ServerName: ", sslc_ServerName);
	myPrintStringNL("sslc_KeyStore: ", sslc_KeyStore);
	myPrintStringNL("sslc_ServerCert: ", sslc_ServerCert);
	myPrintStringNL("sslc_ServerBlob: ", sslc_ServerBlob);
	myPrintStringNL("sslc_ClientCert: ", sslc_ClientCert);
	myPrintStringNL("sslc_ClientBlob: ", sslc_ClientBlob);
#endif

	gMocanaAppsRunning++;

    /* initialize client */
    if (OK > (status = SSL_ASYNC_init(MAX_SSL_CONNECTIONS_ALLOWED, MAX_SSL_CONNECTIONS_ALLOWED)))
    {
		myPrintError("SSL_ASYNC_init::status ", status);
        goto exit;
    }

	if (OK > (status = initUpcallsAndCertStores()))
	{
		myPrintError("initUpcallsAndCertStores::status ", status);
		goto exit;
	}

	myPrintNL("SSL_CLIENTEXAMPLE_main: new connection.")
	if (OK > (status = TCP_CONNECT(&mySocket, (sbyte *)sslc_ServerIpAddr, sslc_ServerPort)))
	{
		myPrintError("TCP_CONNECT::status ", status);
		goto exit;
	}

    if (OK > (connectionInstance = SSL_ASYNC_connect(mySocket, 0, NULL, NULL,
    		(sbyte *)sslc_ServerName, pSslCertStore)))
    {
		myPrintError("SSL_ASYNC_connect::status ", connectionInstance);
        goto exit;
    }

#if defined (__ENABLE_DIGICERT_TLS13__)
#if defined(__ENABLE_DIGICERT_TLS13_PSK__)
    if (OK > SSL_ioctl(connectionInstance, SSL_REQUEST_SESSION_TICKET, &requestTicket))
        goto exit;

    if (OK > SSL_ioctl(connectionInstance, SSL_PSK_KEY_EXCHANGE_MODE, &pskMode/*psk_dhe_ke*/))
        goto exit;

    if (OK > SSL_setServerNameIndication(connectionInstance, sslc_ServerName))
        goto exit;

    if (OK > SSL_setClientSavePSKCallback(connectionInstance, &SSL_CLIENT_savePSKCallback))
    {
        goto exit;
    }

#endif /* __ENABLE_DIGICERT_TLS13_PSK__ */
#endif /* __ENABLE_DIGICERT_TLS13__ */

    /* send SSL client hello */
    if (OK > (status = SSL_ASYNC_start(connectionInstance)))
    {
		myPrintError("SSL_ASYNC_start::status ", status);
        goto exit;
    }

    /* wait for all data to be sent that may be pending (zero == done, negative == error, positive == more bytes) */
    while (0 < SSL_ASYNC_sendMessagePending(connectionInstance));

    /* simulate upcall based TCP/IP stack */
    if (OK > (status = SSL_LOOPBACK_EXAMPLE_simulateAsyncTCP(mySocket, connectionInstance)))
    {
		myPrintError("SSL_LOOPBACK_EXAMPLE_simulateAsyncTCP::status ", status);
        goto exit;
    }

#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__))
    SSL_initiateRehandshake(connectionInstance);

    /* wait for all data to be sent that may be pending (zero == done, negative == error, positive == more bytes) */
    while (0 < SSL_ASYNC_sendMessagePending(connectionInstance));

    /* simulate upcall based TCP/IP stack */
    if (OK > SSL_LOOPBACK_EXAMPLE_simulateAsyncTCP(mySocket, connectionInstance))
        goto exit;
#endif

    /* get the session info before closing the connection (SSL_closeConnection destroys SSLSocket) */
    SSL_getClientSessionInfo(connectionInstance, &sessionIdLen, sessionId, masterSecret);

    SSL_ASYNC_closeConnection(connectionInstance);
    TCP_CLOSE_SOCKET(mySocket); mySocket = 0xffffffff;

    DEBUG_PRINT(DEBUG_SSL_EXAMPLE, "SSL_CLIENTEXAMPLE_main: resuming connection.");
    DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE,(sbyte *)"");

    /* resume session now */
    if (OK > TCP_CONNECT(&mySocket, (sbyte *)sslc_ServerIpAddr, sslc_ServerPort))
        goto exit;

    if (OK > (connectionInstance = SSL_ASYNC_connect(mySocket, sessionIdLen, sessionId,
    	masterSecret, (sbyte *)sslc_ServerName, pSslCertStore)))
    {
		myPrintError("SSL_ASYNC_connect::status ", connectionInstance);
        goto exit;
    }

#if (defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__))
    if (OK > SSL_setClientSavePSKCallback(connectionInstance, &SSL_CLIENT_savePSKCallback))
        goto exit;

    if (OK > SSL_CLIENT_setRetrievePSKCallback(connectionInstance, &myGetPSKCallback))
        goto exit;

    if (OK > SSL_setServerNameIndication(connectionInstance, sslc_ServerName))
        goto exit;

    if (OK > SSL_ioctl(connectionInstance, SSL_PSK_KEY_EXCHANGE_MODE, &pskMode/*psk_dhe_ke*/))
        goto exit;

    if (OK > SSL_ioctl(connectionInstance, SSL_REQUEST_SESSION_TICKET, &requestTicket))
        goto exit;

#if defined(__ENABLE_DIGICERT_TLS13_0RTT__)
    if (NULL != sslc_EarlyData)
    {
        if (OK > SSL_setEarlyData(connectionInstance, (ubyte*)sslc_EarlyData, DIGI_STRLEN((sbyte*)sslc_EarlyData)))
            goto exit;
    }
#endif /* __ENABLE_DIGICERT_TLS13_0RTT__ */
#endif


    /* send SSL client hello */
    if (OK > (status = SSL_ASYNC_start(connectionInstance)))
    {
		myPrintError("SSL_ASYNC_start::status ", status);
        goto exit;
    }

    /* wait for all data to be sent that may be pending (zero == done, negative == error, positive == more bytes) */
    while (0 < SSL_ASYNC_sendMessagePending(connectionInstance));

    /* simulate upcall based TCP/IP stack */
    if (OK > SSL_LOOPBACK_EXAMPLE_simulateAsyncTCP(mySocket, connectionInstance))
        goto exit;

    SSL_ASYNC_closeConnection(connectionInstance);
    TCP_CLOSE_SOCKET(mySocket); mySocket = 0xffffffff;

    for (i = 0; i < 98; i++)
    {
    	DEBUG_PRINTSTR1INT1(DEBUG_SSL_EXAMPLE,
    		(sbyte *)"SSL_CLIENTEXAMPLE_main: resuming connection again: ", i + 3);
    	DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE,(sbyte *)"");

    	/* resume session now */
    	if (OK > (status = TCP_CONNECT(&mySocket, (sbyte *)sslc_ServerIpAddr, sslc_ServerPort)))
    	{
    		myPrintError("TCP_CONNECT::status ", status);
    		goto exit;
    	}

    	if (OK > (connectionInstance = SSL_ASYNC_connect(mySocket, 0, NULL, NULL,
    		(sbyte *)sslc_ServerName, pSslCertStore)))
    	{
    		myPrintError("SSL_ASYNC_connect::status ", status);
    		goto exit;
    	}

    	/* send SSL client hello */
    	if (OK > (status = SSL_ASYNC_start(connectionInstance)))
    	{
    		myPrintError("SSL_ASYNC_start::status ", status);
    		goto exit;
    	}

    	/* simulate upcall based TCP/IP stack */
    	if(97 == i) setStringParameter(&sslc_PageName, "q");
    	if (OK > (status = SSL_LOOPBACK_EXAMPLE_simulateAsyncTCP(mySocket, connectionInstance)))
    	{
    		myPrintError("SSL_LOOPBACK_EXAMPLE_simulateAsyncTCP::status ", status);
    		goto exit;
    	}

    	SSL_ASYNC_closeConnection(connectionInstance);

    	if ((TCP_SOCKET) 0xffffffff != mySocket)
    		TCP_CLOSE_SOCKET(mySocket);
    }

 exit:
	myPrintIntNL("SSL_EXAMPLE: status: ", status);
    if (OK > (ret = uninitUpcallsAndCertStores()))
    {
		myPrintError("SSL_EXAMPLE_uninitUpcallsAndCertStores::ret ", ret);
    }

    if(OK > status)
    {
    	myPrintNL("SSL_CLIENTEXAMPLE_main::Connection failed...")
    	SSL_ASYNC_closeConnection(connectionInstance);
    	if ((TCP_SOCKET) 0xffffffff != mySocket)
    	{
    		TCP_CLOSE_SOCKET(mySocket);
    	}
    }

	if (OK > (ret = SSL_releaseTables()))
	{
		myPrintError("SSL_releaseTables::ret ", ret);
	}

	if (OK > (ret = SSL_shutdownStack()))
	{
		myPrintError("SSL_shutdownStack::ret ", ret);
	}

	myPrintIntNL("SSL_EXAMPLE: ret: ", ret);
	myPrintIntNL("SSL_EXAMPLE: status: ", status);

    /* in your design, you will want to wait for upper layer to signal it's dead */
    RTOS_sleepMS(2000);
    gMocanaAppsRunning--;
    return status;
}
#endif
#endif
#endif
