/*
 * ssl_example_async.c
 *
 * Implementation of a secure HTTP server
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

#if defined(__ENABLE_DIGICERT_WIN_STUDIO_BUILD__)
#include <windows.h>
#endif

#include "../common/moptions.h"

#if defined(__ENABLE_DIGICERT_SSL_SERVER_EXAMPLE__) && !defined(__ENABLE_DIGICERT_SSL_CLIENT_EXAMPLE__)
#if defined(__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__) || defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__)
#if defined(__ENABLE_DIGICERT_EXAMPLES__) || defined(__ENABLE_DIGICERT_BIN_EXAMPLES__)

#include "../common/mtypes.h"
#include "../common/mdefs.h"
#include "../common/merrors.h"
#include "../common/mrtos.h"
#include "../common/mtcp.h"
#include "../common/mocana.h"
#include "../common/debug_console.h"
#include "../common/mstdlib.h"
#include "../common/vlong.h"
#include "../crypto/hw_accel.h"
#include "../common/sizedbuffer.h"
#include "../crypto/cert_store.h"
#include "../common/random.h"

#include "../crypto/pubcrypto.h"
#include "../crypto/ca_mgmt.h"

#include "../common/base64.h"
#include "../crypto/rsa.h"
#ifdef __ENABLE_DIGICERT_DSA__
#include "../crypto/dsa.h"
#include "../crypto/dsa2.h"
#endif
#ifdef __ENABLE_DIGICERT_ECC__
#include "../crypto/primefld.h"
#include "../crypto/primeec.h"
#endif
#include "../crypto/keyblob.h"


#include "../common/tree.h"
#include "../common/absstream.h"
#include "../common/memfile.h"
#include "../asn1/parseasn1.h"
#include "../crypto/crypto.h"
#include "../crypto/pubcrypto.h"
#include "../crypto/pkcs7.h"
#include "../crypto/pkcs12.h"
#include "../common/sizedbuffer.h"
#include "../crypto/cert_store.h"
#include "../ssl/ssl.h"

/*------------------------------------------------------------------*/

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "ssl_cert_utils.h"

#define LINE_SIZE                       (1000)
#define MAX_SSL_CONNECTIONS_ALLOWED     (10)

static TCP_SOCKET mListenSocket;

typedef struct
{
  ubyte     *pCert;
  ubyte4     certLen;
  ubyte     *pKey;
  ubyte4     keyLen;
} P12Content;

#define SAMPLE_PASSWORD_LEN 18
#define SAMPLE_PASSWORD \
    (ubyte)0, (ubyte)'p', (ubyte)0, (ubyte)'a', (ubyte)0, (ubyte)'s', \
    (ubyte)0, (ubyte)'s', (ubyte)0, (ubyte)'w', (ubyte)0, (ubyte)'o', \
    (ubyte)0, (ubyte)'r', (ubyte)0, (ubyte)'d', (ubyte)0, (ubyte)0

#if defined(__ENABLE_DIGICERT_PKCS12_CERT__)
MSTATUS SampleContentHandler (
  const void *context,
  contentTypes type,
  ubyte4 extraInfo,
  const ubyte *content,
  ubyte4 contentLen
  );
#endif

/*------------------------------------------------------------------*/
/* Hard coded parameter defaults.                                   */
/*------------------------------------------------------------------*/
#define PAGENAME_A							"a"
#define PAGENAME_Q							"q"
#define DEFAULT_KEYSTORE_DIRECTIORY 		"./keystore"
/*
#define SSLS_DEF_PORT           			SSL_DEFAULT_TCPIP_PORT
*/
#define SSLS_DEF_PORT           			(1440)
#define SSLS_DEF_KEYSTORE       			DEFAULT_KEYSTORE_DIRECTIORY
#define SSLC_DEF_PAGENAME       			PAGENAME_A
#define SSLS_DEF_SERVERNAME    				"webapptap.securitydemos.net"

#if (defined(__ENABLE_DIGICERT_PKCS12_CERT__))
#define SSLS_DEF_SERVERCERT                 "RSACertCA.p12"
#elif (defined(__ENABLE_DIGICERT_ECC__))
#define SSLS_DEF_SERVERCERT                 "ECCCertCA384.der"
#else
#define SSLS_DEF_SERVERCERT    				"RSACertCA.der"
#endif

#if (defined(__ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__))
#if defined(__ENABLE_DIGICERT_ECC__)
#define SSLS_DEF_SERVERBLOB                 "ECCCertCA384Key.pem"
#else
#define SSLS_DEF_SERVERBLOB                 "RSACertCAKey.pem"
#endif
#elif (defined(__ENABLE_DIGICERT_ECC__))
#define SSLS_DEF_SERVERBLOB                 "ECCCertCA384Key.dat"
#else
#define SSLS_DEF_SERVERBLOB    				"RSACertCAKey.dat"
#endif

#if (defined(__ENABLE_DIGICERT_ECC__))
#define SSLS_DEF_CACERT                     "ClientECCCertCA384.der"
#else
#define SSLS_DEF_CACERT                     "ClientRSACert.der"
#endif


/*------------------------------------------------------------------*/
/* Parameters filled in from args (or elsewhere)                    */
/*------------------------------------------------------------------*/
static unsigned short  ssls_ServerPort     = (1440);
static char * 		   ssls_ServerName     = NULL;
static char * 		   ssls_KeyStore       = NULL;
static char * 		   ssls_PageName       = NULL;
static char * 		   ssls_ServerCert     = SSLS_DEF_SERVERCERT;
static char * 		   ssls_ServerBlob     = SSLS_DEF_SERVERBLOB;
static char *          ssls_CACert         = NULL;
static intBoolean      ssls_getArgs_called = 0;
#if (defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__))
static intBoolean      ssls_useExternalPsk = 0;
#if defined(__ENABLE_DIGICERT_TLS13_0RTT__)
static sbyte4  ssls_maxEarlyDataSize  = 0;
static sbyte4  ssls_recvEarlyDataSize = 0;
#endif
static ubyte*         g_pPSK                = NULL;
static ubyte4         g_pPSKLen             = 0;
static sbyte*         g_pServerInfo         = NULL;
static ubyte4         g_serverInfoLength    = 0;
static ubyte*         g_pPSKIdentity        = NULL;
static ubyte4         g_pPSKIdentityLength  = 0;
#endif

/*------------------------------------------------------------------*/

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
		{kRSACertIdx, SSLS_DEF_SERVERCERT, 0, 0 }
};

static certStorePtr pSslCertStore;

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


/*------------------------------------------------------------------*/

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

    TCP_CLOSE_SOCKET(mListenSocket);
    return TRUE;
}
#endif
#if defined(__ENABLE_DIGICERT_TLS13__)
#if defined(__ENABLE_DIGICERT_TLS13_PSK__)
static sbyte4
SSL_EXAMPLE_funcPtrDeletePSK(sbyte4 connectionInstance,
                                     sbyte *pServerName, ubyte4 serverNameLen,
                                     ubyte *pIdentityPSK, ubyte4 identityLengthPSK,
                                     ubyte *ppsk)
{
    /* TODO Remove the psk */
    return ERR_NOT_IMPLEMENTED;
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
    g_pServerInfo        = (sbyte *) pServerName;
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

#if defined(__ENABLE_DIGICERT_TLS13_0RTT__)
sbyte4 SSL_EXAMPLE_getTLS13EarlyData(sbyte4 connectionInstance, ubyte* pData, ubyte4 dataLen, dataState dataState)
{
    printf("Early data received is %s\n", (char*)pData);
    return 0;
}
#endif /* __ENABLE_DIGICERT_TLS13_0RTT__ */
#endif /* __ENABLE_DIGICERT_TLS13_PSK__ */

static sbyte4
SSL_EXAMPLE_keyUpdate(sbyte4 connectionInstance)
{
    return SSL_sendKeyUpdateRequest(connectionInstance, 1 /* update_request */);
}
#endif /* __ENABLE_DIGICERT_TLS13__ */

/*------------------------------------------------------------------*/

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

        /* if status positive, contains number of bytes that are cached waiting to be sent */
        numBytesSent = numBytesSent + retBytesSent;

        /* you could do something much fancier here, but for example code */
        /* purposes we're going to patiently flush out any data pending in the */
        /* SSL output cache until all pending data is sent to the client */
        while (0 < (status = SSL_ASYNC_sendMessagePending(connectionInstance)))
            ;
    }

    return status;
}


/*------------------------------------------------------------------*/

static void
SSL_EXAMPLE_sendError(sbyte4 connectionInstance, sbyte* errStr)
{
    sbyte reply[1024];
    sbyte4  ret;

    DEBUG_PRINT3(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: Sending error back: ", errStr, "");

    sprintf( (char * )reply, "HTTP/1.0 %s\r\n\r\n", errStr);

    ret = SSL_EXAMPLE_sendMessage(connectionInstance, reply, DIGI_STRLEN(reply));

    if (0 > ret)
        DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: SSL_EXAMPLE_sendMessage return error: ", ret);
}


/*------------------------------------------------------------------*/

static void
SSL_EXAMPLE_sendPseudoFile(sbyte4 connectionInstance, sbyte* fileName, sbyte* httpVer)
{
    sbyte body[1024];
    sbyte reply[1100];
    sbyte4  ret;
    MOC_UNUSED(httpVer);

    DEBUG_PRINT3(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: TestSendPseudoFile ", fileName, " back");

    sprintf((char *)body, "<html><head><title>TestSendPseudoFile</title></head>"
                    "<body>This is the content of the file %s</body></html>",
                    fileName);

    sprintf((char *)reply,
        "HTTP/1.0 200 0\r\nContent-type: text/html\r\nContent-length: %d\r\n\r\n%s\r\n\r\n",
        DIGI_STRLEN(body), body);

    ret = SSL_EXAMPLE_sendMessage(connectionInstance, reply, DIGI_STRLEN(reply));

    if (0 > ret)
        DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: SSL_EXAMPLE_sendMessage return error: ", ret);
}


/*------------------------------------------------------------------*/

static void
SSL_EXAMPLE_sendGoodBye(sbyte4 connectionInstance, sbyte* httpVer)
{
    sbyte   body[1024];
    sbyte   reply[1100];
    sbyte4  ret;
    MOC_UNUSED(httpVer);

    DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE, (sbyte *)"SSL_EXAMPLE_sendPseudoFile: Send good bye");

    sprintf((char *)body, "<html><head><title>Good Bye!</title></head>"
                    "<body>Good Bye!</body></html>");

    sprintf((char *)reply,
        "HTTP/1.0 200 0\r\nContent-type: text/html\r\nContent-length: %d\r\n\r\n%s\r\n\r\n",
        DIGI_STRLEN(body), body);

    ret = SSL_EXAMPLE_sendMessage(connectionInstance, reply, DIGI_STRLEN(reply));

    if (0 > ret)
        DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE_sendPseudoFile: SSL_EXAMPLE_sendMessage return error: ", ret);
}


/*------------------------------------------------------------------*/

static void
SSL_EXAMPLE_sendBigResponseA(sbyte4 connectionInstance, sbyte* fileName, sbyte* httpVer)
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


    DEBUG_PRINT3(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: Sending response ", fileName, " back");

    sprintf((char *)reply, "HTTP/1.0 200 0\r\nContent-type: text/html\r\nContent-length: %d\r\n\r\n", size);


    for (j = 0; j < size / LINE_SIZE; j++)
    {
        ubyte4 bs;
        sbyte buf[40];
        sprintf((char *)buf, "%d_bytes_", (j+1) * LINE_SIZE);


        for (bs = 0; bs < DIGI_STRLEN(buf); bs++)
            line[6 + bs] = buf[bs];

        ret = SSL_EXAMPLE_sendMessage(connectionInstance, line, LINE_SIZE);

        if (0 > ret)
            DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: SSL_EXAMPLE_sendMessage return error: ", ret);

        if (0 > ret)
            return;
    }

    sprintf((char *)reply, "\r\n\r\n");

    ret = SSL_EXAMPLE_sendMessage(connectionInstance, reply, DIGI_STRLEN(reply));

    if (0 > ret)
        DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: SSL_EXAMPLE_sendMessage return error: ", ret);
}


/*------------------------------------------------------------------*/

static void
SSL_EXAMPLE_sendBigResponseB(sbyte4 connectionInstance, sbyte* fileName, sbyte* httpVer)
{
    sbyte4  size        = 100000;
    sbyte*  reply      = malloc(size);
    sbyte*  body       = malloc(size);
    sbyte4  j;
    sbyte4  body_len;
    sbyte4  ret;
    MOC_UNUSED(httpVer);

    sprintf((char *)body, "<html><head><title>SSL TestSendBigResponse</title></head>"
                "<body>SSL TestSendBigResponse %s<br><pre>",
                fileName);

    while (size - 2000 > (body_len = DIGI_STRLEN(body)))
    {
        sprintf((char *)body, "%s|<--- body length %d    ", body, body_len);
        for (j = 0; j < 30; j++)
            sprintf((char *)body, "%s@@@@@@@@@@@@@@@@@@@ %d ", body, (body_len = DIGI_STRLEN(body)));
        sprintf((char *)body, "%s\n", body);
    }

    sprintf((char *)body, "%s</body></html>", body);

    DEBUG_PRINT3(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: Sending file ", fileName, " back");

    sprintf((char *)reply,
        "HTTP/1.0 200 0\r\nContent-type: text/html\r\nContent-length: %d\r\n\r\n%s\r\n\r\n",
        DIGI_STRLEN(body), body);

    ret = SSL_EXAMPLE_sendMessage(connectionInstance, reply, DIGI_STRLEN(reply));

    if (0 > ret)
        DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: SSL_EXAMPLE_sendMessage return error: ", ret);

    FREE(body);
    FREE(reply);
}

/*------------------------------------------------------------------*/

static void
SSL_EXAMPLE_sendBigResponseC(sbyte4 connectionInstance, sbyte* fileName, sbyte* httpVer)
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

        DEBUG_PRINT3(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE_sendBigResponseC: Sending file ", fileName, " back");

        sprintf((char *)body, "<html><head><title>SSL TestSendBigResponse</title></head>"
                    "<body>SSL TestSendBigResponse %s<br><pre>",
                    fileName);

        while (size - 2000 > (body_len = DIGI_STRLEN(body)))
        {
            sprintf((char *)body, "%s|<--- body length %d    ", body, body_len);
            for (j = 0; j < 30; j++)
                sprintf((char *)body, "%s@@@@@@@@@@@@@@@@@@@ %d ", body, (body_len = DIGI_STRLEN(body)));
            sprintf((char *)body, "%s\n", body);
        }

        sprintf((char *)body, "%s</body></html>", body);

        sprintf((char *)reply,
            "HTTP/1.0 200 OK\r\nContent-type: text/html\r\nContent-length: %d\r\n\r\n%s\r\n\r\n",
            DIGI_STRLEN(body), body);

        DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE, (sbyte *)"SSL_EXAMPLE_sendBigResponseC: calling SSL_send()");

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
        if (0 > (ret = SSL_EXAMPLE_sendMessage(connectionInstance, reply, 8000)))
            break;
    }
#endif

    DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE_sendBigResponseC: SSL_send() return status = ", ret);

} /* SSL_EXAMPLE_sendBigResponseC */


/*------------------------------------------------------------------*/

static sbyte4
SSL_EXAMPLE_processRequest(sbyte4 connectionInstance, sbyte* lpBuf)
{
    sbyte szSeps[] = " \n";
    sbyte *cpToken, *fileName, *httpVer;
    sbyte4 status = 0;

    cpToken = (sbyte *) strtok((char *)lpBuf, (char *)szSeps);
    if (0 != DIGI_STRCMP(cpToken, (const sbyte *)"GET") && 0 != DIGI_STRCMP(cpToken, (const sbyte *)"get"))
    {
        /* Send "not implemented" error */
        SSL_EXAMPLE_sendError(connectionInstance, (sbyte *)"501 Not Implemented");
        goto exit;
    }

    /* Get the file name */
    fileName = (sbyte *) strtok(NULL, (const char *)szSeps);
    if (fileName == NULL)
    {
        /* Send "bad request" error */
        SSL_EXAMPLE_sendError(connectionInstance, (sbyte *)"400 Bad Request");
        goto exit;
    }

    httpVer = (sbyte *) strtok(NULL, (const char *)szSeps);
    if (httpVer == NULL)
    {
        /* Send "bad request" error */
        SSL_EXAMPLE_sendError(connectionInstance, (sbyte *)"400 Bad Request");
        goto exit;
    }

    switch (fileName[1])
    {
        case 'a':
            SSL_EXAMPLE_sendBigResponseA(connectionInstance, fileName, httpVer);
            break;
        case 'b':
            SSL_EXAMPLE_sendBigResponseB(connectionInstance, fileName, httpVer);
            break;
        case 'c':
            SSL_EXAMPLE_sendBigResponseC(connectionInstance, fileName, httpVer);
            break;
        case 'q':
            SSL_EXAMPLE_sendGoodBye(connectionInstance, httpVer);
            status = 'q';
            break;
        default:
            SSL_EXAMPLE_sendPseudoFile(connectionInstance, fileName, httpVer);
            break;
    }

exit:
    return status;
}


/*------------------------------------------------------------------*/

sbyte4 bufIndex;
sbyte buffer[16384];

static void
receiveUpCall(sbyte4 connectionInstance, ubyte *pData, ubyte4 dataLen)
{
    MOC_UNUSED(connectionInstance);

    /* this is a really dumb down example, but still a good proof of concept */
    if (0 < dataLen)
    {
        memcpy(buffer + bufIndex, pData, dataLen);
        bufIndex += dataLen;
    }
}


/*------------------------------------------------------------------*/

static sbyte4
SSL_EXAMPLE_getRequest(TCP_SOCKET socketClient, sbyte4 connectionInstance)
{
    ubyte tcpBuffer[512];
    sbyte4     found       = FALSE;
    sbyte4     status;

    /* reset fake state */
    bufIndex = 0;
    memset(buffer, 0x00, 16384);

    while (!found)
    {
        ubyte4 nRet = 0;

        /* wait for all data to be sent that may be pending (zero == done, negative == error, positive == more bytes) */
        while (0 < (status = SSL_ASYNC_sendMessagePending(connectionInstance)))
            ;

        if (OK > status)
            goto exit;

        if (OK > (status = TCP_READ_AVL(socketClient, (sbyte *)tcpBuffer, 512, &nRet, 0)))
            goto exit;

        if (OK > (status = SSL_ASYNC_recvMessage(connectionInstance, tcpBuffer, nRet)))
            goto exit;

        found = (bufIndex > 4) && (0 == DIGI_STRCMP((const sbyte *)"\r\n\r\n", buffer + bufIndex - 4));
    }

    DEBUG_PRINT3(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: Request =\n", CRLF, buffer);

    status = SSL_EXAMPLE_processRequest(connectionInstance, buffer);

exit:
    if (0 > status)
    {
#ifdef __ENABLE_DIGICERT_SSL_ALERTS__
		/* example code for sending alerts on error/close */
		sbyte4  alertId;
		sbyte4  alertClass;

		if (0 <= SSL_lookupAlert(connectionInstance, status, &alertId, &alertClass))
		{
			status = SSL_sendAlert(connectionInstance, alertId, alertClass);
		}
#endif
	DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: SSL_EXAMPLE_processRequest return error: ", status);
    }
    return status;
}


/*------------------------------------------------------------------*/

static sbyte4
SSL_EXAMPLE_startFakeServer(ubyte2 portNo)
{
    sbyte4     status = 0;
    sbyte4     ret;

    if (0 > (status = TCP_LISTEN_SOCKET((int *)&mListenSocket, portNo)))
    {
        DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE, (sbyte *)"SSL_EXAMPLE: Could not create listen socket");
        goto exit;
    }


#if defined(WIN32)
    SetConsoleCtrlHandler( HandlerRoutine, TRUE);
#endif

    myPrintIntNL("SSL_EXAMPLE: Server listening on port ", portNo);
    DIGICERT_log(MOCANA_SSL, LS_INFO, (sbyte *)"SSL server listening for clients");

    /* Loop forever accepting connections */
    while ('q' != status)
    {
        intBoolean  isBreakSignalRequest = FALSE;
        sbyte4         connectionInstance;

        /* Block on accept() */
        TCP_SOCKET socketClient;
        status = TCP_ACCEPT_SOCKET(&socketClient, mListenSocket, &isBreakSignalRequest);

        if ((TRUE == isBreakSignalRequest) || (status < 0))
        {
            DEBUG_PRINTNL(DEBUG_SSL_EXAMPLE, (sbyte *)"SSL_EXAMPLE_startFakeServer: accept failed.");
            goto exit;
        }

        DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: Connection accepted on socket: ", socketClient);

        if (0 > (connectionInstance = SSL_ASYNC_acceptConnection(socketClient, pSslCertStore)))
        {
            DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE_startFakeServer: SSL_ASYNC_acceptConnection failed. ", connectionInstance);
            TCP_CLOSE_SOCKET(socketClient);
            continue;
        }
#ifndef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__
        if (OK > (status = SSL_setSessionFlags(connectionInstance, SSL_FLAG_NO_MUTUAL_AUTH_REQUEST)))
        {
            myPrintError("startHttpsThread: SSL_EXAMPLE_setSession failed::status ", status);
            SSL_ASYNC_closeConnection(connectionInstance);
            goto exit;
        }
#endif

#if ((defined(__ENABLE_DIGICERT_TLS13__)) && (defined(__ENABLE_DIGICERT_TLS13_PSK__)) && (defined(__ENABLE_DIGICERT_TLS13_0RTT__)))
        if (ssls_maxEarlyDataSize > 0 )
        {
            if (OK > (status = SSL_setMaxEarlyDataSize(connectionInstance, ssls_maxEarlyDataSize)))
            {
                myPrintError("startHttpsThread: SSL_setMaxEarlyDataSize failed::status ", status);
            }
        }

        if (ssls_recvEarlyDataSize > 0 )
        {
            if (OK > (status = SSL_setRecvEarlyDataSize(connectionInstance, ssls_recvEarlyDataSize)))
            {
                myPrintError("startHttpsThread: SSL_setRecvEarlyDataSize failed::status ", status);
            }
        }
#endif

        status = SSL_EXAMPLE_getRequest(socketClient, connectionInstance);

#if defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT_EXAMPLE__)
        if (OK > (status = SSL_sendPosthandshakeAuthCertificateRequest(connectionInstance)))
        {
            goto exit;
        }

        if ('q' == SSL_EXAMPLE_getRequest(socketClient, connectionInstance))
        {
            SSL_ASYNC_closeConnection(connectionInstance);
            goto exit;
        }

#endif

#if 0
        /* This while loop is required to try to read the certificate and certificate verify in case of post-handshake auth */
        while(1)
        {
            sbyte buff[2048] = {0};
            sbyte4 nRet;

            if (0 > (status =  SSL_ASYNC_recvMessage(connectionInstance, buff, &nRet, 0 /*!!!!*/)))
            {
                DEBUG_ERROR(DEBUG_SSL_EXAMPLE, (sbyte *)"SSL_EXAMPLE: SSL_Receive returned error ", status);
                goto exit;
            }
        }
        /* SSL_EXAMPLE_getRequest(socketClient, connectionInstance); */
#endif

        ret = SSL_ASYNC_closeConnection(connectionInstance);

        if (0 > ret)
            DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_EXAMPLE: SSL_ASYNC_closeConnection return error: ", ret);

        TCP_CLOSE_SOCKET(socketClient);
    }

exit:
    TCP_CLOSE_SOCKET(mListenSocket);

    return status;
}


/*------------------------------------------------------------------*/

static sbyte4
openStateUpcall(sbyte4 connectionInstance, sbyte4 isRehandshake)
{
    DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "OpenStateUpcall: secure connection established! connectionInstance = ", connectionInstance);

    return OK;
}


/*------------------------------------------------------------------*/

static void
startTimerUpcall(sbyte4 connectionInstance, ubyte4 msTimerExpire, sbyte4 future)
{
    MOC_UNUSED(connectionInstance);
    MOC_UNUSED(msTimerExpire);
    MOC_UNUSED(future);
}

#if defined(__ENABLE_DIGICERT_PKCS12_CERT__)
MSTATUS SampleContentHandler (const void *context, contentTypes type,
  ubyte4 extraInfo,
  const ubyte *content,
  ubyte4 contentLen
  )
{
  MSTATUS status;
  P12Content *pCertAndKey = (P12Content *)context;
  ubyte *pBuffer = NULL;
  /* We are going to be passed either a cert or a key. Copy whatever we are
   * passed and store it in the appropriate field of the context.
   */
  status = DIGI_MALLOC ((void **)&pBuffer, contentLen);
  if (OK != status)
    goto exit;

  status = DIGI_MEMCPY ((void *)pBuffer, (void *)content, contentLen);
  if (OK != status)
    goto exit;

  /* In a real app, it is possible to have several certs. This sample assumes a
   * P12 structure will contain only one cert. That is, we're going to have a
   * private key and its associated cert. But it is possible to have several
   * certs, such as a collection of CA and root certs, or even a key, its cert,
   * and the CA and root cert all in one bundle.
   * If you want to handle that possibility, you will have to write different
   * code than this sample.
   */
  if ( (CERT == type) && (X509 == extraInfo) )
  {
    if (NULL != pCertAndKey->pCert)
    {
      DIGI_FREE ((void **)&(pCertAndKey->pCert));
    }
    pCertAndKey->pCert = pBuffer;
    pCertAndKey->certLen = contentLen;
    pBuffer = NULL;
  }
  else if (KEYINFO == type)
  {
    if (NULL != pCertAndKey->pKey)
    {
      DIGI_FREE ((void **)&(pCertAndKey->pKey));
    }
    pCertAndKey->pKey = pBuffer;
    pCertAndKey->keyLen = contentLen;
    pBuffer = NULL;
  }
  else
  {
    status = ERR_NOT_IMPLEMENTED;
  }

exit:

  if (NULL != pBuffer)
  {
    DIGI_FREE ((void **)&pBuffer);
  }

  return (status);
}
#endif
static sbyte4
initUpcallsAndCertStores()
{
    ubyte4 i;
    certDescriptor certDesc = {0};
    SizedBuffer certificate;
    MSTATUS status = OK;
	char * fullpath = NULL;

	SSL_sslSettings()->funcPtrOpenStateUpcall = openStateUpcall;
	SSL_sslSettings()->funcPtrReceiveUpcall = receiveUpCall;
	SSL_sslSettings()->funcPtrStartTimer = startTimerUpcall;

#if defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__)
    SSL_setServerSavePSKCallback(SSL_EXAMPLE_funcPtrSavePSK);
    SSL_setServerLookupPSKCallback(SSL_EXAMPLE_funcPtrLookupPSKParams);
    SSL_setServerDeletePSKCallback(SSL_EXAMPLE_funcPtrDeletePSK);
    SSL_setFuncPtrGetHintPSK(SSL_LOOPBACK2_EXAMPLE_funcPtrGetHintPSK);
#endif
#if defined(__ENABLE_DIGICERT_PKCS12_CERT__)
    ubyte4 flag, contentsLen,keyBlobLen;
    ubyte *pKeyBlob = NULL;
    ubyte *pContents = NULL;
    AsymmetricKey asymKey;
    ubyte pPassword[SAMPLE_PASSWORD_LEN] = {
        SAMPLE_PASSWORD
    };

    P12Content certAndKey = {
        NULL, 0, NULL, 0
    };

    ASN1_ITEMPTR pP12Item = NULL;
    CStream cStream;
    MemFile memFile;

    SSL_CERT_UTILS_getFullPath(ssls_KeyStore, ssls_ServerCert, &fullpath);
    if(NULL != fullpath)
    {
        ubyte4 contentsLen;
        ubyte *pContents = NULL;

        if (OK > (status = DIGICERT_readFile(fullpath,
            &pContents, &contentsLen)))
        {
            myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
            goto exit;
        }

        status = CRYPTO_initAsymmetricKey (&asymKey);
        if (OK != status)
            goto exit;
        /* For the P12 calls, we need to DER decode first.*/
        status = (MSTATUS)MF_attach (&memFile, contentsLen, pContents);
        if (OK != status)
            goto exit;

        CS_AttachMemFile (&cStream, &memFile);

        status = ASN1_Parse (cStream, &pP12Item);
        if (OK != status)
            goto exit;

        /* Call this function to read the P12 data.
         * The handler is what we're doing with the extracted data. In this case,
         * we're simply copying the data.
         */
        status = PKCS12_ExtractInfo (
        MOC_SYM(handle) MOC_ASYM(handle) pP12Item, cStream, (ubyte *)pPassword, 18,
            NULL, NULL, (void *)&certAndKey, SampleContentHandler);
        if (OK != status)
            goto exit;

        /* From P12, we have the key data in DER format, but the key store needs it
         * as key blob.
         */
        if (NULL != certAndKey.pKey)
        {

            status = CRYPTO_initAsymmetricKey (&asymKey);
            if (OK != status)
                goto exit;

            status = CRYPTO_deserializeAsymKey (
            certAndKey.pKey, certAndKey.keyLen, NULL, &asymKey);
            if (OK != status)
                goto exit;
        }
        status = CRYPTO_serializeAsymKey(&asymKey, mocanaBlobVersion2, &certDesc.pKeyBlob, &certDesc.keyBlobLength);
        if (OK != status)
            goto exit;
        /*status = CA_MGMT_convertPKCS8KeyToKeyBlob (
        certAndKey.pKey, certAndKey.keyLen, &pKeyBlob, &keyBlobLen);
        if (OK != status)
            goto exit;*/

        certificate.length = certAndKey.certLen;
        certificate.data = certAndKey.pCert;
        /*certDesc.pKeyBlob = pKeyBlob;
        certDesc.keyBlobLength = keyBlobLen;*/
}
#else /* not define __ENABLE_DIGICERT_PKCS12_CERT__ */

    SSL_CERT_UTILS_getFullPath(ssls_KeyStore, ssls_ServerCert, &fullpath);

    if(NULL != fullpath)
    {

        if (OK > (status = DIGICERT_readFile(fullpath,&certDesc.pCertificate, &certDesc.certLength)))
        {
    	    myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
	        goto exit;
        }
    }

    SSL_CERT_UTILS_getFullPath(ssls_KeyStore, ssls_ServerBlob, &fullpath);
    if(NULL != fullpath)
    {
#if (defined(__ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__))
        AsymmetricKey asymKey;
        ubyte4 contentsLen;
        ubyte *pContents = NULL;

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
        if (OK > (status = DIGICERT_readFile(fullpath, &certDesc.pKeyBlob, &certDesc.keyBlobLength)))
        {
            myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
            goto exit;
        }
#endif /* __ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__ */
    }
    certificate.length = certDesc.certLength;
    certificate.data = certDesc.pCertificate;

#endif /* __ENABLE_DIGICERT_PKCS12_CERT__ */

    if (OK > (status = CERT_STORE_createStore(&pSslCertStore))) {
		goto exit;
     }


    if (OK > (status = CERT_STORE_addIdentityWithCertificateChain(
    		pSslCertStore, &certificate, 1, certDesc.pKeyBlob, certDesc.keyBlobLength))) {
     	goto exit;
     }

    FREE(certDesc.pCertificate); certDesc.pCertificate = 0;
    FREE(certDesc.pKeyBlob); certDesc.pKeyBlob = 0;

#if (!defined(__ENABLE_DIGICERT_PKCS12_CERT__))
    if (ssls_CACert)
    {
	    ubyte*	certData = NULL;
	    ubyte4	certLength = 0;
        SSL_CERT_UTILS_getFullPath(ssls_KeyStore, ssls_CACert, &fullpath);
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
            SSL_CERT_UTILS_getFullPath(ssls_KeyStore, gRootCerts[i].fileName, &fullpath);

            if(NULL != fullpath)
            {
                if (OK > (status = DIGICERT_readFile(fullpath,
                    &gRootCerts[i].certData, &gRootCerts[i].certLength)))
                {
                    myPrintStringError("initUpcallsAndCertStores::DIGICERT_readFile()::file ", fullpath);
                    goto exit;
                }
            }

            if (OK > (status = CERT_STORE_addTrustPoint(pSslCertStore, gRootCerts[i].certData, gRootCerts[i].certLength))) {
                goto exit;
            }
        }
    }
#endif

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
 	 if (NULL != ssls_ServerName)
 	 {
 		 FREE(ssls_ServerName);
 	 }
 	 if (NULL != ssls_KeyStore)
 	 {
 		 FREE(ssls_KeyStore);
 	 }
 	 if (NULL != ssls_PageName)
 	 {
 		 FREE(ssls_PageName);
 	 }
 	 if (NULL != ssls_ServerCert)
 	 {
 		 FREE(ssls_ServerCert);
 	 }
 	 if (NULL != ssls_ServerBlob)
 	 {
 		 FREE(ssls_ServerBlob);
 	 }
    return status;
}

/*------------------------------------------------------------------*/

static void
setStringParameter(char** param, char* value)
{
	*param = MALLOC((DIGI_STRLEN((const sbyte *)value))+1);
	DIGI_MEMCPY(*param, value, DIGI_STRLEN((const sbyte *)value));
	(*param)[DIGI_STRLEN((const sbyte *)value)] = '\0';
}

extern sbyte4
SSL_EXAMPLE_getArgs(int argc, char *argv[])
{
	sbyte4 status = 0;
	int i;
	char *temp;
	int portSet=0, serverNameSet=0, keyStoreSet=0, serverCertSet=0, serverBlobSet=0, caCertSet = 0;

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
/*	myPrintIntNL("Argc= ", argc);
	for (i = 0; i < argc; i++) {
		myPrintInt("Argv[", i);
		myPrintStringNL("]= ", argv[i]);
	}
*/
#endif

	ssls_getArgs_called++;
	for (i = 1; i < argc; i++)
	{
		if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_port") == 0)
		{
			if (++i < argc)
			{
				temp = argv[i];
				ssls_ServerPort = (unsigned short) DIGI_ATOL((const sbyte *)temp,NULL);
				portSet = 1;
			}
			continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_servername") == 0)
		{
			{
				if (++i < argc)
				{
					setStringParameter(&ssls_ServerName, argv[i]);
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
					setStringParameter(&ssls_KeyStore, argv[i]);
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
					setStringParameter(&ssls_ServerCert, argv[i]);
					serverCertSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_server_keyblob") == 0)
		{
			{
				if (++i < argc)
				{
					setStringParameter(&ssls_ServerBlob, argv[i]);
					serverBlobSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_ca_cert") == 0)
		{
			{
				if (++i < argc)
				{
					setStringParameter(&ssls_CACert, argv[i]);
					caCertSet = 1;
				}
				continue;
			}
		}
#if defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__)
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_external_psk") == 0)
        {
            {
                ssls_useExternalPsk = TRUE;
                continue;
            }
        }
#ifdef __ENABLE_DIGICERT_TLS13_0RTT__
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_max_early_data_size") == 0)
        {
            {
                if (++i < argc)
                {
                    ssls_maxEarlyDataSize = atoi(argv[i]);
                }
                continue;
            }
        }
#endif
#endif
	}

	/*Set defaults if nothing entered from command line*/
	if (!portSet)
	{
		ssls_ServerPort = SSLS_DEF_PORT;
	}
	if (!serverNameSet)
	{
		setStringParameter(&ssls_ServerName, SSLS_DEF_SERVERNAME);
	}
	if (!keyStoreSet)
	{
		setStringParameter(&ssls_KeyStore, SSLS_DEF_KEYSTORE);
	}
	if (!serverCertSet)
	{
		setStringParameter(&ssls_ServerCert, SSLS_DEF_SERVERCERT);
	}
	if (!serverBlobSet)
	{
		setStringParameter(&ssls_ServerBlob, SSLS_DEF_SERVERBLOB);
	}
	if (!caCertSet)
    {
        setStringParameter(&ssls_CACert, SSLS_DEF_CACERT);
    }
    return status;
}

/*------------------------------------------------------------------*/

/* This is only for build the SSL client using Microsoft Visual Studio project */
#ifdef __ENABLE_DIGICERT_WIN_STUDIO_BUILD__
int main(int argc, char *argv[])
{
	void* dummy = NULL;
#else
extern int
SSL_EXAMPLE_main(void* dummy)
{
#endif
    MSTATUS			status = OK;
    sbyte4             ret = OK;
    MOC_UNUSED(dummy);

#ifdef __ENABLE_DIGICERT_WIN_STUDIO_BUILD__
	if (OK > ( status = (MSTATUS) SSL_EXAMPLE_getArgs(argc, argv))) /* Initialize parameters to default values */
		return (int) status;
#else
	if (ssls_getArgs_called == 0) {
		SSL_EXAMPLE_getArgs(0, NULL); /* Initialize parameters to default values */
	}
#endif

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
	myPrintNL("Entering SSL_EXAMPLE_main...");
	myPrintIntNL("ssls_ServerPort: ", ssls_ServerPort);
	myPrintStringNL("ssls_ServerName: ", ssls_ServerName);
	myPrintStringNL("ssls_KeyStore: ", ssls_KeyStore);
	myPrintStringNL("ssls_PageName: ", ssls_PageName);
	myPrintStringNL("ssls_ServerCert: ", ssls_ServerCert);
	myPrintStringNL("ssls_ServerBlob: ", ssls_ServerBlob);
#endif

    gMocanaAppsRunning++;

#ifdef __ENABLE_DIGICERT_WIN_STUDIO_BUILD__
	if (OK > (status = DIGICERT_initDigicert()))
      goto exit;
#endif

	if (OK > (status = SSL_CERT_UTILS_populateCertificateDir(ssls_KeyStore)))
	{
		myPrintError("SSL_CERT_UTILS_releaseCertificateInfos::status ", status);
		goto exit;
	}

	if (OK > (status = SSL_CERT_UTILS_releaseCertificateInfos()))
	{
		myPrintError("SSL_CERT_UTILS_releaseCertificateInfos::status ", status);
		goto exit;
	}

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

	SSL_EXAMPLE_startFakeServer(ssls_ServerPort);

	if (OK > (status = SSL_releaseTables()))
	{
		myPrintError("SSL_releaseTables::status ", status);
	}

	if (OK > (status = SSL_shutdownStack()))
	{
		myPrintError("SSL_shutdownStack::status ", status);
		goto exit;
	}

	/* in your design, you will want to wait for upper layer to signal it's dead */
	RTOS_sleepMS(2000);

exit:
	if (OK > (ret = uninitUpcallsAndCertStores()))
	{
		myPrintError("SSL_EXAMPLE_uninitUpcallsAndCertStores::ret ", ret);
	}

	myPrintIntNL("SSL_EXAMPLE: ret: ", ret);
	myPrintIntNL("SSL_EXAMPLE: status: ", status);

#if defined(__ENABLE_DIGICERT_WIN_STUDIO_BUILD__)
endprog:
#endif

    gMocanaAppsRunning--;
    return status;
}

#endif /* __ENABLE_DIGICERT_EXAMPLES__ */
#endif /* defined(__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__) && !defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__) */
#endif
