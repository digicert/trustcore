/*
 * dtls_server.inc
 *
 * DTLS Server Specific Functionality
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

#ifndef __DTLS_SERVER_INC__
#define __DTLS_SERVER_INC__

#include "../../ssl/ssl.h"
#include "../../ssl/sslsock.h"
#include "../../ssl/sslsock_priv.h"
#include "../../common/timer.h"

#ifdef __ENABLE_DIGICERT_DTLS_SERVER__

#ifdef __ENABLE_DIGICERT_TLS13__
/* TLS 1.3 : Random value that identifies HRR.
 * RFC : 4.1.3.  Server Hello.
 */
static const ubyte serverHrrRandomCopy[] = {
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
    0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
    0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c
};

CipherSuiteInfo gCipherSuites[];
#if defined(__ENABLE_DIGICERT_SSL_FIPS__)
const ubyte2 gCipherIdFIPSExclusion[];
#endif

/* A bit map representing the supported groups.
 * Defined in sslsock.c
 */
extern ubyte4 getSupportedGroups();

#ifndef GROUP_BIT_MASK
/* same as in sslsock.c */
#define SUPPORTED_GROUP_MASK        (0xFF00)
#define PQC_SUPPORTED_GROUP_MASK    (0x0200)   
#define PQC_OFFSET 8 
#define GROUP_BIT_MASK(group) (PQC_SUPPORTED_GROUP_MASK == (group & SUPPORTED_GROUP_MASK) ? (1 << ((group & 0x1F) + PQC_OFFSET)) : (1 << (group & 0x1F)))
#endif

#endif /* __ENABLE_DIGICERT_TLS13__ */

extern sbyte4 SSL_findConnectionInstance(SSLSocket *pSSLSock);
extern MSTATUS defragment(SSLSocket *pSSLSock, intBoolean isPostHandshake);

static MSTATUS sslHelloStateMachine(SSLSocket* pSSLSock);

#ifdef __ENABLE_DIGICERT_TLS13__
typedef struct CookieListNode
{
    struct CookieListNode* next;
    struct CookieListNode* prev;
    ubyte* pCookie;
    ubyte4 cookieLen;
    ubyte* pClientHello;
    ubyte4 clientHelloLen;
    ubyte* pServerHello;
    ubyte4 serverHelloLen;
    ubyte4 timeAdded;
} CookieListNode;

typedef struct CookieDoublyLinkedList
{
    struct CookieListNode* head;
    struct CookieListNode* tail;
} CookieDoublyLinkedList;

typedef struct CookieListDtls13
{
    CookieDoublyLinkedList cookieList;
    RTOS_MUTEX cookieListMutex;
} CookieListDtls13;

static CookieListDtls13 cookieList;

static MSTATUS sendACK(SSLSocket* pSSLSock, RecordListNodePtr pRecords, ubyte4 recordsLen);
static void freeReceivedRecords(SSLSocket *pSSLSock);
static MSTATUS freeStateRecvRecords(PostHandshakeState *pState);
static MSTATUS processKeyUpdateRequestDTLS(SSLSocket *pSSLSock, ubyte *pMsg, ubyte2 msgLen);
MSTATUS SSLSOCK_sendKeyUpdateRequestDTLS(SSLSocket *pSSLSock, ubyte isRequest);

#ifdef __ENABLE_DIGICERT_TLS13_PSK__
static MSTATUS SSL_SERVER_sendNewSessionTicket(SSLSocket *pSSLSock);
#endif
static MSTATUS addReceivedRecord(SSLSocket* pSSLSock);
static MSTATUS addReceivedRecordNode(SSLSocket *pSSLSock, enum postHandshakeType type);

#define DTLS13_MAX_COOKIE_CACHE_ENTRIES 128

static void clearNode(CookieListNode *node);

static void removeOldestCookieDtls13(CookieDoublyLinkedList *pList)
{
    CookieListNode *pNode = pList->tail;

    pList->tail = pNode->prev;
    if (NULL != pList->tail)
        pList->tail->next = NULL;
    else
        pList->head = NULL;

    clearNode(pNode);
    DIGI_FREE((void **)&pNode);
}

static MSTATUS addCookieToListDtls13(ubyte *pCookie, ubyte4 cookieLen,
    ubyte *pClientHello, ubyte4 clientHelloLen, ubyte *pServerHello, ubyte4 serverHelloLen)
{
    MSTATUS status = OK;
    CookieListNode* pNewNode = NULL;
    CookieListNode* pCurrent = NULL;
    CookieDoublyLinkedList *pList = NULL;
    ubyte4 upTime;
    ubyte4 count = 0;

    if ((NULL == pCookie) || (0 == cookieLen) || (NULL == pClientHello) ||
        (0 == clientHelloLen) || (NULL == pServerHello) || (0 == serverHelloLen))
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    pList = &(cookieList.cookieList);
    RTOS_mutexWait(cookieList.cookieListMutex);
    upTime = RTOS_getUpTimeInMS();

    while (NULL != pList->tail &&
           upTime - pList->tail->timeAdded >= TIMEOUT_DTLS_HELLO_VERIFY_COOKIE)
        removeOldestCookieDtls13(pList);

    /* create new node */
    if (OK > (status = DIGI_CALLOC((void**)&pNewNode, 1, sizeof(CookieListNode))))
        goto release;

    status = DIGI_MALLOC_MEMCPY ((void**)&pNewNode->pCookie, cookieLen, pCookie, cookieLen);
    if (OK != status)
        goto release;

    pNewNode->cookieLen = cookieLen;
    
    status = DIGI_MALLOC_MEMCPY((void**)&pNewNode->pClientHello, clientHelloLen, pClientHello, clientHelloLen);
    if (OK != status)
        goto release;

    pNewNode->clientHelloLen = clientHelloLen;

    status = DIGI_MALLOC_MEMCPY((void**)&pNewNode->pServerHello, serverHelloLen, pServerHello, serverHelloLen);
    if (OK != status)
        goto release;

    pNewNode->serverHelloLen = serverHelloLen;

    for (pCurrent = pList->head; NULL != pCurrent; pCurrent = pCurrent->next)
        count++;
    while (count >= DTLS13_MAX_COOKIE_CACHE_ENTRIES)
    {
        removeOldestCookieDtls13(pList);
        count--;
    }

    pNewNode->timeAdded = upTime;
    if (NULL == pList->head)
    {
        pList->head = pNewNode;
        pList->tail = pNewNode;
        goto release;
    }

    pNewNode->next = pList->head;
    pList->head->prev = pNewNode;
    pList->head = pNewNode;

release:
    RTOS_mutexRelease(cookieList.cookieListMutex);
exit:
    if (OK != status && NULL != pNewNode)
    {
        clearNode(pNewNode);
        DIGI_FREE((void **)&pNewNode);
    }
    return status;
}

static void clearNode(CookieListNode *node)
{
    if (NULL == node)
        return;

    if (NULL != node->pCookie)
        DIGI_FREE((void **)&node->pCookie);

    if (NULL != node->pClientHello)
        DIGI_FREE((void **)&node->pClientHello);

    if (NULL != node->pServerHello)
        DIGI_FREE((void **)&node->pServerHello);
}

MSTATUS lookUpCookieDtls13(ubyte *pCookie, ubyte4 cookieLen,
    ubyte **pClientHello, ubyte4 *pClientHelloLen, ubyte **pServerHello, ubyte4 *pServerHelloLen)
{
    MSTATUS status = OK;
    ubyte4 upTime;
    CookieListNode* pCurrent = NULL;
    CookieListNode* pNextNode = NULL;
    CookieListNode* pOutdatedNode = NULL;
    CookieListNode* pFoundNode = NULL;
    CookieDoublyLinkedList *pList;
    sbyte4 cmpRes = -1;

    if ((NULL == pCookie) || (0 == cookieLen) || (NULL == pClientHello) ||
        (NULL == pClientHelloLen) || (NULL == pServerHello) || (NULL == pServerHelloLen))
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    pList = &cookieList.cookieList;

    /* search from the end. */
    RTOS_mutexWait(cookieList.cookieListMutex);
    upTime = RTOS_getUpTimeInMS();

    pCurrent = pList->tail;
    while (NULL != pCurrent)
    {
        if (upTime - pCurrent->timeAdded >= TIMEOUT_DTLS_HELLO_VERIFY_COOKIE)
        {
            pOutdatedNode = pCurrent;
            pCurrent = pCurrent->prev;
            continue;
        }

        if (pCurrent->cookieLen == cookieLen)
        {
            status = DIGI_MEMCMP(pCurrent->pCookie, pCookie, cookieLen, &cmpRes);
            if (OK != status)
                break;

            if (0 == cmpRes)
            {
                pFoundNode = pCurrent;
                /* check if pFoundNode is head node */
                if (pFoundNode->prev)
                {
                    /* not head node */
                    pFoundNode->prev->next = pFoundNode->next;
                    if (pFoundNode->next)
                    {
                        /* not tail node */
                        pFoundNode->next->prev = pFoundNode->prev;
                    }
                    else
                    {
                        /* tail node */
                        pList->tail = pFoundNode->prev;
                    }
                }
                else
                {
                    /* head node */
                    pList->head = pFoundNode->next;
                    if (pFoundNode->next)
                    {
                        /* not tail node */
                        pFoundNode->next->prev = NULL;
                    }
                    else
                    {
                        /* if pFoundNode->next is null, we have empty list */
                        pList->tail = NULL;
                    }
                }
                pFoundNode->next = NULL;
                pFoundNode->prev = NULL;
                break;
            }
        }

        pCurrent = pCurrent->prev;
    }

    /* separate outdated nodes */
    if (NULL != pOutdatedNode)
    {
        if(NULL == pOutdatedNode->prev)
        {
            /* head node is outdated, remove entire list */
            pList->head = NULL;
            pList->tail = NULL;
        }
        else
        {
            pOutdatedNode->prev->next = NULL;
            pList->tail = pOutdatedNode->prev;
        }
    }

    RTOS_mutexRelease(cookieList.cookieListMutex);

    if (NULL != pOutdatedNode)
    {
        /* delete all out of date nodes */
        pCurrent = pOutdatedNode;
        while (NULL != pCurrent)
        {
            pNextNode = pCurrent->next;
            clearNode(pCurrent);
            DIGI_FREE((void **)&pCurrent);
            pCurrent = pNextNode;
        }
    }

    if (NULL != pFoundNode)
    {
        DIGI_FREE((void **)&pFoundNode->pCookie);
        *pClientHello = pFoundNode->pClientHello;
        *pClientHelloLen = pFoundNode->clientHelloLen;
        *pServerHello = pFoundNode->pServerHello;
        *pServerHelloLen = pFoundNode->serverHelloLen;
    }

exit:
    if ((OK == status) && (NULL == pFoundNode))
    {
        status = ERR_NOT_FOUND;
    }
    DIGI_FREE((void **)&pFoundNode);
    return status;
}

static void clearDoublyLinkedList(CookieDoublyLinkedList *pList)
{
    CookieListNode *pCurrent = NULL;
    CookieListNode *pNext = NULL;

    if (NULL == pList)
        return;

    pCurrent = pList->head;
    while(pCurrent)
    {
        pNext = pCurrent->next;
        clearNode(pCurrent);
        DIGI_FREE((void **)&pCurrent);
        pCurrent = pNext;
    }
    pList->head = pList->tail = NULL;
}

MSTATUS initCookieListDtls13()
{
    cookieList.cookieList.head = NULL;
    cookieList.cookieList.tail = NULL;

    return RTOS_mutexCreate(&cookieList.cookieListMutex, 0, 0);
}

void freeCookieListDtls13()
{
    RTOS_mutexWait(cookieList.cookieListMutex);
    clearDoublyLinkedList(&cookieList.cookieList);
    RTOS_mutexRelease(cookieList.cookieListMutex);

    RTOS_mutexFree(&cookieList.cookieListMutex);

}
#endif /* __ENABLE_DIGICERT_TLS13__ */

/*------------------------------------------------------------------*/

static MSTATUS
sendServerHelloRetryRequest(ubyte clientHelloMinorVersion, ubyte clientHandshakeMinorVersion,
    ubyte2 negotiatedVersion, ubyte *pSessionId, ubyte sessionIdLen, ubyte *pCipherSuite,
    ubyte2 preferredGroup, ubyte2 keyShareGroup,
    ubyte *pHelloCookie, ubyte4 helloCookieLen, ubyte *buffer, ubyte4 *pBufferLength);
static MSTATUS sendServerHelloVerifyRequest(ubyte clientHelloMinorVersion, ubyte clientHandshakeMinorVersion, ubyte *pHelloCookie, ubyte4 helloCookieLen, ubyte *buffer, ubyte4 *pBufferLength);
extern MSTATUS generateHelloCookie(MOC_IP_ADDRESS peerAddr, ubyte* pClientHello, ubyte version, ubyte *pHelloCookie, ubyte4 *pHelloCookieLen, ubyte4 dtlsVersion);
#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__))
static MSTATUS resetRetransmissionSessionInfo(SSLSocket *pSSLSock);
#endif
static MSTATUS releaseRetransmissionBuffer(SSLSocket *pSSLSock);
#ifdef __ENABLE_DIGICERT_TLS13__
static MSTATUS releaseRetransmissionBufferType(SSLSocket *pSSLSock, ubyte4 type);
#endif
static MSTATUS addDataToRetransmissionBuffer(SSLSocket *pSSLSock, ubyte recordType, const sbyte* data, sbyte4 dataSize);
static MSTATUS sendDataDTLS(SSLSocket* pSSLSock, ubyte protocol, const sbyte* data, sbyte4 dataSize, intBoolean skipEmptyMesg);

/*------------------------------------------------------------------*/

/* NOTE: cookie is one byte of version number (0 or 1), followed by the real content of the cookie */
extern MSTATUS
generateHelloCookie(MOC_IP_ADDRESS peerAddr, ubyte* pClientHello, ubyte version, ubyte *pHelloCookie, ubyte4 *pHelloCookieLen, ubyte4 dtlsVersion)
{
    MSTATUS status = OK;
    ubyte4 len;
    sslSettings *pSettings = SSL_sslSettings();
    ubyte *addr;
    ubyte4 addrLen;
    ubyte addrBuf[MOCADDRSIZE];
    ubyte4 newUpTime;
    ubyte4 cookieSecretLen = SSL_SHA_FINGER_PRINT_SIZE;

    /* The version in the valid cookie received should be
     * either 1 or 0;
     * If a zero length cookie is received, version is passed as 255.
     * Any other value leads to out-of-bounds access.
     */
    if ((version != 0) && (version != 1) && (version != 255))
    {
        status = ERR_DTLS_BAD_HELLO_COOKIE;
        goto exit;
    }

#ifdef __ENABLE_DIGICERT_TLS13__
    if (dtlsVersion == DTLS13_MINORVERSION)
    {
        cookieSecretLen = SSL_SHA512_FINGER_PRINT_SIZE;
    }
#endif

    /* if it has been too long since helloCookieSecretLastGenTime, generate a new secret */
    newUpTime = RTOS_getUpTimeInMS();
    if ((newUpTime - pSettings->helloCookieSecretLastGenTime) >= TIMEOUT_DTLS_HELLO_VERIFY_COOKIE)
    {
        /* it's time to regenerate secret */
        pSettings->helloCookieVersion = (0 == pSettings->helloCookieVersion? 1 : 0);
        pSettings->helloCookieSecretLastGenTime = newUpTime;
        pSettings->helloCookieSecretLen[pSettings->helloCookieVersion] = cookieSecretLen;
        if (OK > (status = SSL_rngFun(cookieSecretLen, pSettings->helloCookieSecret[pSettings->helloCookieVersion])))
            goto exit;
    }

    if (255 == version)
    {
        version = pSettings->helloCookieVersion;
    }

    TEST_MOC_IPADDR6(peerAddr, {addr=addrBuf; DIGI_MEMCPY(addrBuf, MOCADDR(*peerAddr),MOCADDRSIZE); addrLen = MOCADDRSIZE;})
        {addr = addrBuf; addrLen = MOCADDRSIZE; DIGI_HTONL(addr, GET_MOC_IPADDR4(peerAddr)); }

    /* use version, clientRandomValue, sessionIdLen, and sessionId to calculate cookie */
    len = 2 + SSL_RANDOMSIZE + 1 + *(pClientHello + 2 + SSL_RANDOMSIZE);

    *(pHelloCookie) = version;
#ifdef __ENABLE_DIGICERT_TLS13__
    if (dtlsVersion == DTLS13_MINORVERSION)
    {
        *pHelloCookieLen = SHA512_RESULT_SIZE + 1; /* for 1 byte version + SHA512 */
        if (OK > (status = HMAC_SHA512(MOC_HASH(pSettings->hwAccelCookie)
                                        pSettings->helloCookieSecret[version],
                                        pSettings->helloCookieSecretLen[version],
                                        addrBuf, addrLen,
                                        pClientHello, len,
                                        pHelloCookie+1)))
            goto exit;
    }
    else
#endif
    {
        *pHelloCookieLen = 21; /* for 1 byte version + SHA1 */
        if (OK > (status = HMAC_SHA1(MOC_HASH(pSettings->hwAccelCookie)
                                        pSettings->helloCookieSecret[version],
                                        pSettings->helloCookieSecretLen[version],
                                        addrBuf, addrLen,
                                        pClientHello, len,
                                        pHelloCookie+1)))
            goto exit;
    }
exit:
    return status;
}

/*------------------------------------------------------------------*/

extern MSTATUS
verifyClientHelloCookie(MOC_IP_ADDRESS peerAddr, ubyte *pReceived, ubyte4 length, ubyte *pToSend, ubyte4 *pToSendLen)
{
    ubyte*              rest;
    ubyte               sessionIdLen;
    DTLSHandshakeHeader* pSHSH;
    sbyte4              recordSize;
    sbyte4              recLen; /* length of handshake record */
    sbyte4              remainingLen = 0;
    DTLSRecordHeader*   pSrh = (DTLSRecordHeader *)pReceived;
    MSTATUS             status = ERR_SSL_PROTOCOL;
    sbyte4              cmpCookieResult;
    ubyte               helloCookie[CERT_MAXDIGESTSIZE+1];
    ubyte4              helloCookieLen = 0;
    ubyte4              rxHelloCookieLen = 0;
    ubyte               clientHelloMinorVersion;
    ubyte               clientHandshakeMinorVersion;
    ubyte*              pHelloCookie = NULL;
    ubyte2              negotiatedVersion = (DTLS1_MAJORVERSION << 8) | DTLS12_MINORVERSION;
#ifdef __ENABLE_DIGICERT_TLS13__
    ubyte*              pData;
    ubyte4              tmpLen;
    ubyte4              totalExtensionsLen;
    ubyte2              extensionType;
    ubyte2              extensionLen;
    ubyte*              pTemp = NULL;
    ubyte               versionLen = 0;
    ubyte               cookieLen = 0;
    ubyte               supportedVersionExtension = 0;
    ubyte*              pSessionId = NULL;
    ubyte               pCipherSuite[2]; /* pick first cipher suite since this is not actually being negotiated */
    ubyte               *pCiphers = NULL;
    ubyte4              cipherListLen = (COUNTOF(gCipherSuites));
    intBoolean          cipherFound = FALSE;
    ubyte4              i = 0;
    ubyte4              j = 0;
#if defined(__ENABLE_DIGICERT_SSL_FIPS__)
    ubyte4              fipsCipherlistLen = (COUNTOF(gCipherIdFIPSExclusion));
    intBoolean          skipCipher = FALSE;
#endif
    ubyte*              pSupportedGroupsExt = NULL;
    ubyte2              supportedGroupsExtLen = 0;
    ubyte*              pKeyShareExt = NULL;
    ubyte2              keyShareExtLen = 0;
    sslSettings *pSettings = SSL_sslSettings();
    ubyte2              keyShareGroup = 0;
    ubyte2              preferredGroup = 0;
    ubyte2              keyShareEntryLength;
#endif

    if (length < sizeof(DTLSRecordHeader) + sizeof(DTLSHandshakeHeader) ||
        getShortValue(pSrh->recordLength) > length - sizeof(DTLSRecordHeader))
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

    /* verify record type */
    if (pSrh->protocol != SSL_HANDSHAKE)
    {
        status = ERR_SSL_PROTOCOL_RECEIVE_RECORD;
        goto exit;
    }

    /* verify versions */
    if ((pSrh->majorVersion != DTLS1_MAJORVERSION))  /* do not check minor version here */
        goto exit;

    clientHelloMinorVersion = pSrh->minorVersion;
    if (clientHelloMinorVersion != DTLS10_MINORVERSION && clientHelloMinorVersion != DTLS12_MINORVERSION)
        goto exit;

    if (length < (sizeof(DTLSRecordHeader) + sizeof(DTLSHandshakeHeader)))
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

    recordSize = getShortValue(pSrh->recordLength);
    if ((sizeof(DTLSRecordHeader) + recordSize) > length)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

    /* verifications */
    pSHSH = (DTLSHandshakeHeader *) (pReceived + sizeof(DTLSRecordHeader));
    recLen = getMediumValue(pSHSH->handshakeSize);
    if ((pSHSH->handshakeType != SSL_CLIENT_HELLO)  ||
        (recLen + sizeof(DTLSHandshakeHeader) != (ubyte4) recordSize))
    {
        goto exit;
    }

    remainingLen = recLen;
    /* in all cases, jump over the session id*/
    rest = (ubyte*)pSHSH + sizeof(DTLSHandshakeHeader);

    if (1 >= remainingLen)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

    clientHandshakeMinorVersion = *(rest+1);  /* Picking Handshake Record Minor Version */;

    if ((2 + 32 + 1) >= remainingLen)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

    rest += 2 + 32; /* skip over version, random */
    remainingLen -= (2 + 32);

    sessionIdLen = *rest++;
    remainingLen -= 1;

    if (sessionIdLen >= remainingLen)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }
#ifdef __ENABLE_DIGICERT_TLS13__
    pSessionId = rest; /* used when negotiating DTLS 1.3 */
#endif
    rest += sessionIdLen;
    remainingLen -= sessionIdLen;

    /* verify cookie */
    if (1 >= remainingLen)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }
    rxHelloCookieLen = *rest++;
    remainingLen -= 1;

    if ((sbyte4) rxHelloCookieLen >= remainingLen)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

#ifdef __ENABLE_DIGICERT_TLS13__
    pCipherSuite[0] = 0;
    pCipherSuite[1] = 0;
    /* DTLS 1.3 is enabled, we must check for supported version + cookie extensions */
    pData = rest;
    pData += rxHelloCookieLen;
    remainingLen -= rxHelloCookieLen;

    if (2 >= remainingLen)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

    /* cipher suites length */
    tmpLen = getShortValue(pData);
    pData += 2;
    remainingLen -= 2;

    if ((sbyte4) tmpLen >= remainingLen)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

    /* select cipher based on gCipherSuites */
    for (i = 0; i < cipherListLen; i++)
    {
        pCiphers = pData;
#if defined(__ENABLE_DIGICERT_SSL_FIPS__)
        /* if it is in exclude list skip cipher. */
        skipCipher = FALSE;
        for (j = 0; j < fipsCipherlistLen; j++)
        {
            if (gCipherSuites[i].cipherSuiteId == gCipherIdFIPSExclusion[j])
            {
                skipCipher = TRUE;
                break;
            }
        }

        if (TRUE == skipCipher)
            continue; /* do not check this cipher against list */
#endif

        for (j = 0; j < tmpLen/2; j++)
        {
            ubyte2 cipher = getShortValue(pCiphers);
            if (cipher == gCipherSuites[i].cipherSuiteId)
            {
                /* found a match */
                pCipherSuite[0] = 0xFF&(cipher >> 8);
                pCipherSuite[1] = 0xFF&cipher;
                cipherFound = TRUE;
                break;
            }
            pCiphers += 2;
        }
        if (TRUE == cipherFound)
            break;
    }

    /* cipher suites */

    pData += tmpLen;
    remainingLen -= tmpLen;

    if (1 >= remainingLen)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

    /* compression methods length */
    tmpLen = *pData++;
    remainingLen -= 1;
    if ((sbyte4) tmpLen >= remainingLen)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

    pData += tmpLen;
    remainingLen -= tmpLen;

    if (2 >= remainingLen)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

    /* extensions length */
    totalExtensionsLen = getShortValue(pData);
    pData+=2;
    remainingLen -= 2;

    if (totalExtensionsLen > remainingLen)
    {
        status = ERR_SSL_PROTOCOL_PROCESS_CLIENT_HELLO;
        goto exit;
    }

    /* pData points to the start of extensions */
    if(totalExtensionsLen == 0)
    {
        status = ERR_SSL_PROTOCOL_VERSION;
        goto exit;
    }

    while(totalExtensionsLen > 0)
    {
        if (4 > totalExtensionsLen)
        {
            status = ERR_SSL_EXTENSION_LENGTH;
            goto exit;
        }

        extensionType = getShortValue(pData);
        pData += 2;
        totalExtensionsLen -= 2;

        extensionLen = getShortValue(pData);
        pData += 2;
        totalExtensionsLen -= 2;

        if (extensionLen > totalExtensionsLen)
        {
            status = ERR_SSL_EXTENSION_LENGTH;
            goto exit;
        }

        if(extensionType == tlsExt_supported_versions)
        {
            ubyte minSupportedVersion = DTLS12_MINORVERSION;
            status = ERR_SSL_PROTOCOL_VERSION;

            supportedVersionExtension = 1;

            /* Check that the version in legacy version field is TLS 1.2, if this extension is found */
            if(clientHelloMinorVersion != DTLS12_MINORVERSION)
            {
                /* TODO: handle print statements */
                /* DEBUG_PRINT(DEBUG_SSL_TRANSPORT, "Legacy version not set correctly \n"); */
                status = ERR_SSL_PROTOCOL;
                break; /* we might still be looking for cookie extension */
            }

            /* Skip version Length */
            if (extensionLen < 1)
            {
                status = ERR_SSL_EXTENSION_LENGTH;
                goto exit;
            }
            pTemp = pData;
            versionLen = *pTemp;
            pTemp++;

            if (versionLen != (extensionLen - 1) || versionLen & 1)
            {
                status = ERR_SSL_EXTENSION_LENGTH;
                goto exit;
            }

            /* TODO: handle run time flags? */
            ubyte2 pVersion;
            while (versionLen > 0)
            {
                pVersion = getShortValue(pTemp);
                if (minSupportedVersion >= (pVersion & 0x00FF))
                {
                    switch(pVersion & 0x00FF)
                    {
                        case DTLS13_MINORVERSION:
                            negotiatedVersion = pVersion;
                            status = OK;
                            break;
                        default:
                            break;
                    }
                }
                versionLen -= 2;
                pTemp += 2;
            }
        } else if(extensionType == tlsExt_cookie)
        {
            /* If we are receiving a cookie extension during a DTLSconnection,
                * we know we are negotiating DTLS 1.3 */
            ubyte2 receivedCookieLen;
            if (extensionLen < sizeof(ubyte2))
            {
                status = ERR_SSL_EXTENSION_LENGTH;
                goto exit;
            }
            pTemp = pData;
            receivedCookieLen = getShortValue(pTemp);
            if (receivedCookieLen != extensionLen - sizeof(ubyte2) ||
                receivedCookieLen > sizeof(helloCookie))
            {
                status = ERR_SSL_EXTENSION_LENGTH;
                goto exit;
            }
            cookieLen = (ubyte) receivedCookieLen;
            pHelloCookie = pTemp + sizeof(ubyte2);
        }
        else if(extensionType == tlsExt_supportedGroups)
        {
            if (extensionLen < sizeof(ubyte2))
            {
                status = ERR_SSL_EXTENSION_LENGTH;
                goto exit;
            }
            supportedGroupsExtLen = getShortValue(pData);
            if ((supportedGroupsExtLen & 1) ||
                supportedGroupsExtLen != extensionLen - sizeof(ubyte2))
            {
                status = ERR_SSL_EXTENSION_LENGTH;
                goto exit;
            }
            pSupportedGroupsExt = pData + sizeof(ubyte2);
        }
        else if(extensionType == tlsExt_key_share)
        {
            if (extensionLen < sizeof(ubyte2))
            {
                status = ERR_SSL_EXTENSION_LENGTH;
                goto exit;
            }
            keyShareExtLen = getShortValue(pData);
            if (keyShareExtLen != extensionLen - sizeof(ubyte2))
            {
                status = ERR_SSL_EXTENSION_LENGTH;
                goto exit;
            }
            pKeyShareExt = pData + sizeof(ubyte2);
        }
        pData += extensionLen;
        totalExtensionsLen -= extensionLen;
    }
#endif

#ifdef __ENABLE_DIGICERT_TLS13__
    if (negotiatedVersion == ((DTLS1_MAJORVERSION << 8) | DTLS13_MINORVERSION))
    {
        /* This is a DTLS 1.3 ClientHello message */

        if (0 == pCipherSuite[0] && 0 == pCipherSuite[1])
        {
            /* no matching cipher suite found */
            status = ERR_SSL_PROTOCOL_PROCESS_CLIENT_HELLO;
            goto exit;
        }

        /* RFC 9147 5.3 ClientHello Message
         * If a DTLS 1.3 ClientHello is received with any other value in this field,
         * the server MUST abort the handshake with an "illegal_parameter" alert.
        */
        if (0 != rxHelloCookieLen)
        {
            /* TODO: illegal parameter handling */
            status = ERR_SSL_PROTOCOL_PROCESS_CLIENT_HELLO;
            goto exit;
        }

        rxHelloCookieLen = cookieLen;

        /* RFC 8446 2.1 Incorrect DHE share
         * If the client has not provided a sufficient "key_share" extension
         * (e.g., it includes only DHE or ECDHE groups unacceptable to or
         * unsupported by the server), the server corrects the mismatch with a
         * HelloRetryRequest and the client needs to restart the handshake with
         * an appropriate "key_share" extension.
         */
        if (NULL != pSupportedGroupsExt && supportedGroupsExtLen > 0 &&
            NULL != pKeyShareExt && keyShareExtLen > 0)
        {
            ubyte2 curve;
            /* getSupportedGroups() returns a bit field of supported groups
             * server is compiled with.
             */
            ubyte4 supportedGroups = getSupportedGroups();

            /* for every overlapping group, check if there is a
             * matching key share.
             */
            for (int i = 0; i < supportedGroupsExtLen; i+=2)
            {
                ubyte2 group;
                group = getShortValue(pSupportedGroupsExt+i);

                if (GROUP_BIT_MASK(group) & supportedGroups)
                {
                    if (0 == preferredGroup)
                    {
                        preferredGroup = group;
                    }

                    /* We found a match, look for it in key share extension */
                    ubyte* pTempKeyShareExt    = pKeyShareExt;
                    ubyte4 tempKeyShareExtLen = keyShareExtLen;

                    while (tempKeyShareExtLen > 0)
                    {
                        if (4 > tempKeyShareExtLen)
                        {
                            status = ERR_SSL_EXTENSION_LENGTH;
                            goto exit;
                        }

                        curve = getShortValue(pTempKeyShareExt);
                        pTempKeyShareExt += 2;
                        tempKeyShareExtLen -= 2;

                        keyShareEntryLength = getShortValue(pTempKeyShareExt);
                        pTempKeyShareExt += 2;
                        tempKeyShareExtLen -= 2;

                        if (keyShareEntryLength > tempKeyShareExtLen)
                        {
                            /* length of each keyShareEntry should not exceed the total KeyShare extension data length */
                            status = ERR_SSL_EXTENSION_LENGTH;
                            goto exit;
                        }

                        pTempKeyShareExt += keyShareEntryLength;
                        tempKeyShareExtLen -= keyShareEntryLength;

                        if (curve == group)
                        {
                            keyShareGroup = curve;
                            break;
                        }
                    }

                    if (keyShareGroup > 0)
                    {
                        break;
                    }
                }
            }
        }
    }
    else {
        /* Use cookie in header if this is DTLS 1.2 or earlier version. */
        pHelloCookie = rest;
    }
#else
    pHelloCookie = rest;
#endif

    cmpCookieResult = -1;
    if (OK > (status = generateHelloCookie(peerAddr, (ubyte *)(pSHSH + 1),
                                           (0 == rxHelloCookieLen? 255 : *(pHelloCookie)),
                                           helloCookie, &helloCookieLen, (negotiatedVersion & 0x00FF))))
        goto exit;

    /* Generated cookie length is greater than 0 &&
     * Lengths of generated and received cookies match
     */
    if ((0 < helloCookieLen) && (rxHelloCookieLen == helloCookieLen))
    {
        DIGI_CTIME_MATCH(pHelloCookie, helloCookie, helloCookieLen, &cmpCookieResult);
    }

    if (cmpCookieResult != 0)
    {
        /* Server should send HelloVerifyRequest (what about resume?) */
        status = ERR_DTLS_BAD_HELLO_COOKIE;

#ifdef __ENABLE_DIGICERT_TLS13__
        if (negotiatedVersion == ((DTLS1_MAJORVERSION << 8) | DTLS13_MINORVERSION))
        {
            if (OK <= sendServerHelloRetryRequest(clientHelloMinorVersion, clientHandshakeMinorVersion,
                negotiatedVersion, pSessionId, sessionIdLen, pCipherSuite, preferredGroup, keyShareGroup, helloCookie, helloCookieLen, pToSend, pToSendLen))
            {
                addCookieToListDtls13((ubyte *)helloCookie, helloCookieLen, (ubyte *)pReceived + sizeof(DTLSRecordHeader), length - sizeof(DTLSRecordHeader),
                    (ubyte *)pToSend + sizeof(DTLSRecordHeader), *pToSendLen - sizeof(DTLSRecordHeader));
            }
            goto exit;
        }
        else
#endif
        {
            sendServerHelloVerifyRequest(clientHelloMinorVersion, clientHandshakeMinorVersion,  helloCookie, helloCookieLen, pToSend, pToSendLen);
            goto exit;
        }
    }

exit:
    return status;
}

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_TLS13__
static MSTATUS
sendServerHelloRetryRequest(ubyte clientHelloMinorVersion, ubyte clientHandshakeMinorVersion,
    ubyte2 negotiatedVersion, ubyte *pSessionId, ubyte sessionIdLen, ubyte *pCipherSuite,
    ubyte2 preferredGroup, ubyte2 keyShareGroup,
    ubyte *pHelloCookie, ubyte4 helloCookieLen, ubyte *buffer, ubyte4 *pBufferLength)
{
    ubyte4              length;
    DTLSHandshakeHeader* pHSH;
    ubyte*    pSRH;
    ubyte*              pVarPart;
    MSTATUS             status       = OK;
    ubyte4              totalExtensionsLength;

    /* supported_version (extension type + length + version number) */
    totalExtensionsLength = 2 + 2 + 2;

    /* Cookie: ext_type(2) + ext_len(2) + cookie_len(2) + Cookie (1 byte version + SHA512) */
    totalExtensionsLength += 2 + 2 + 2 + helloCookieLen;

    /* Did not find a valid supported group. */
    if (0 == preferredGroup)
    {
        *pBufferLength = 0;
        status = ERR_SSL_PROTOCOL_PROCESS_CLIENT_HELLO;
        goto exit;
    }

    /* found supported group, but no matching key_share entry. */
    if (0 == keyShareGroup)
    {
        /* send key_share extension with KeyShareHelloRetryRequest. */
        /* key_share: ext_type(2) + ext_len(2) + group(2) */
        totalExtensionsLength += 2 + 2 + 2;
    }

    /* compute the size of HelloVerifyRequest */
    length = (ubyte2)(sizeof(DTLSRecordHeader) + /* Record layer header */
                                                sizeof(DTLSHandshakeHeader) + /* Handshake header */
                                                2 + /* legacy version */
                                                sizeof(serverHrrRandomCopy) + /* random */
                                                1 + /* legacy sesion ID length */
                                                DTLS13_SESSION_ID_ECHO_LEN(sessionIdLen) + /* legacy session ID */
                                                2 + /* cipher suite */
                                                1 + /* legacy compression method */
                                                2 + /* extension length */
                                                totalExtensionsLength /* extensions */);
    if (*pBufferLength < length)
    {
        *pBufferLength = 0;
        status = ERR_MEM_;
        goto exit;
    }
    *pBufferLength = length;

    /* HelloRetryRequest ******************/
    pSRH = buffer;

    DTLS_SET_RECORD_HEADER(pSRH, SSL_HANDSHAKE, clientHelloMinorVersion, 0, 0, length - sizeof(DTLSRecordHeader));

    pHSH = (DTLSHandshakeHeader*)(buffer + sizeof(DTLSRecordHeader));

    setMediumValue(pHSH->handshakeSize, (ubyte2)(length - sizeof(DTLSHandshakeRecord)));
    pHSH->handshakeType = SSL_SERVER_HELLO;

    DTLS_SET_HANDSHAKE_HEADER_EXTRA(pHSH, 0, (ubyte2)(length - sizeof(DTLSHandshakeRecord)));

    pVarPart = (ubyte *)(pHSH + 1);
    /* write version information */
    *pVarPart++ = DTLS1_MAJORVERSION; /* major version */
    *pVarPart++ = clientHandshakeMinorVersion;

    /* TLS 1.3 : Random value that identifies HRR.
    * RFC : 4.1.3.  Server Hello.
    */
    DIGI_MEMCPY(pVarPart, serverHrrRandomCopy, sizeof(serverHrrRandomCopy));
    pVarPart += sizeof(serverHrrRandomCopy);

    *pVarPart++ = DTLS13_SESSION_ID_ECHO_LEN(sessionIdLen);
    DIGI_MEMCPY(pVarPart, pSessionId, DTLS13_SESSION_ID_ECHO_LEN(sessionIdLen));
    pVarPart += DTLS13_SESSION_ID_ECHO_LEN(sessionIdLen);

    *pVarPart++ = *pCipherSuite;
    *pVarPart++ = *(pCipherSuite + 1);

    /* compression byte */
    *pVarPart++ = 0;

    /* write supported version extension */
    setShortValue(pVarPart, (ubyte2)totalExtensionsLength);
    pVarPart += sizeof(ubyte2);

    if (0 == keyShareGroup)
    {
        /* extension type */
        setShortValue(pVarPart, (ubyte2)tlsExt_key_share);
        pVarPart += sizeof(ubyte2);
        /* extension length */
        setShortValue(pVarPart, 2);
        pVarPart += sizeof(ubyte2);
        /* preferred group */
        setShortValue(pVarPart, preferredGroup);
        pVarPart += sizeof(ubyte2);
    }

    /* extension type */
    setShortValue(pVarPart, (ubyte2)tlsExt_supported_versions);
    pVarPart += sizeof(ubyte2);
    /* extension length */
    setShortValue(pVarPart, 2);
    pVarPart += sizeof(ubyte2);
    /* supported version */
    setShortValue(pVarPart, negotiatedVersion);
    pVarPart += sizeof(ubyte2);

    /* write cookie extension */
    setShortValue(pVarPart, (ubyte2)tlsExt_cookie);
    pVarPart += sizeof(ubyte2);

    /* Total length */
    setShortValue(pVarPart, (ubyte2)(helloCookieLen + 2));
    pVarPart += sizeof(ubyte2);

    /* Cookie length */
    setShortValue(pVarPart, (ubyte2)(helloCookieLen));
    pVarPart += sizeof(ubyte2);

    DIGI_MEMCPY(pVarPart, pHelloCookie, helloCookieLen);

exit:

    if (OK > status)
        DEBUG_ERROR(DEBUG_SSL_TRANSPORT, (sbyte*)"sendServerHelloRetryRequest() returns status = ", status);

    return status;
}
#endif

/*------------------------------------------------------------------*/

/* NOTE: ws should never send this for rehandshake */

static MSTATUS
sendServerHelloVerifyRequest(ubyte clientHelloMinorVersion, ubyte clientHandshakeMinorVersion, ubyte *pHelloCookie, ubyte4 helloCookieLen, ubyte *buffer, ubyte4 *pBufferLength)
{
    ubyte4              length;
    DTLSHandshakeHeader* pHSH;
    ubyte*    pSRH;
    ubyte*              pVarPart;
    MSTATUS             status       = OK;

    /* compute the size of HelloVerifyRequest */
    length = (ubyte)(sizeof(DTLSRecordHeader) + sizeof(DTLSHandshakeHeader) + 2 +
                                  1 + helloCookieLen);
    *pBufferLength = length;

    if (*pBufferLength < length)
    {
        status = ERR_MEM_;
        goto exit;
    }

    /* HelloVerifyRequest ******************/
    pSRH = buffer;

    DTLS_SET_RECORD_HEADER(pSRH, SSL_HANDSHAKE, clientHelloMinorVersion, 0, 0, length - sizeof(DTLSRecordHeader));

    pHSH = (DTLSHandshakeHeader*)(buffer + sizeof(DTLSRecordHeader));

    setMediumValue(pHSH->handshakeSize, (ubyte2)(length - sizeof(DTLSHandshakeRecord)));
    pHSH->handshakeType = SSL_SERVER_HELLO_VERIFY_REQUEST;

    DTLS_SET_HANDSHAKE_HEADER_EXTRA(pHSH, 0, (ubyte2)(length - sizeof(DTLSHandshakeRecord)));

    pVarPart = (ubyte *)(pHSH + 1);
    /* pointer to variable part */
    *pVarPart++ = DTLS1_MAJORVERSION; /* major version */
    *pVarPart++ = clientHandshakeMinorVersion;
    *pVarPart++ = helloCookieLen;
    /* fill cookie part */
    DIGI_MEMCPY(pVarPart, pHelloCookie, helloCookieLen);

exit:

    if (OK > status)
        DEBUG_ERROR(DEBUG_SSL_TRANSPORT, (sbyte*)"sendServerHelloVerifyRequest() returns status = ", status);

    return status;

} /* SSL_SERVER_sendServerHelloVerifyRequest */

/*------------------------------------------------------------------*/

static MSTATUS
dtlsHandleServerHandshakeMessages(SSLSocket *pSSLSock)
{
    ubyte2  recordLen = pSSLSock->recordSize;
    sbyte*  pMsg    = pSSLSock->pReceiveBuffer;
    ubyte2  msgSeq;
    MSTATUS status;
    DTLSHandshakeHeader* pSHSH = (DTLSHandshakeHeader *)pMsg;

    if (OK > (status = defragment(pSSLSock, FALSE)))
        goto exit;

    /* check buffer to see whether we have any handshake message in buffer
    * ready to process */
    msgSeq = getShortValue(pSHSH->msgSeq);
    if (msgSeq == pSSLSock->nextRecvSeq)
    {
        while ( (pSSLSock->nextRecvSeq >= pSSLSock->msgBase) &&
            (MAX_HANDSHAKE_MESG_IN_FLIGHT > (pSSLSock->nextRecvSeq - pSSLSock->msgBase)) &&
            (pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq - pSSLSock->msgBase].ptr) &&
            (pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq - pSSLSock->msgBase].firstHoleOffset == 65535) )
        {
            pSSLSock->pReceiveBuffer = (sbyte*)pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq - pSSLSock->msgBase].ptr;
            pSSLSock->recordSize = pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq - pSSLSock->msgBase].recordSize;
            if (OK > (status = handleServerHandshakeMessages(pSSLSock)))
            {
                FREE(pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq - pSSLSock->msgBase].ptr);
                pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq - pSSLSock->msgBase].ptr = NULL;
                pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq - pSSLSock->msgBase].recordSize = 0;
                
#ifdef __ENABLE_DIGICERT_TLS13__
                freeMsgBufferDescrRecords(&pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq-pSSLSock->msgBase]);
#endif
                /* restore pReceiveBuffer */
                pSSLSock->pReceiveBuffer = pMsg;
                pSSLSock->recordSize = recordLen;
                goto exit;
            }
            
#ifdef __ENABLE_DIGICERT_TLS13__
            freeMsgBufferDescrRecords(&pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq-pSSLSock->msgBase]);
#endif
            FREE(pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq - pSSLSock->msgBase].ptr);
            pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq - pSSLSock->msgBase].ptr = NULL;
            pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq - pSSLSock->msgBase].recordSize = 0;
            pSSLSock->nextRecvSeq++;
        }
        pSSLSock->pReceiveBuffer = pMsg;
        pSSLSock->recordSize = recordLen;
    }
exit:
    return status;
}

/*------------------------------------------------------------------*/

/* starts with kDtlsWaiting with no timer */

static MSTATUS
SSL_SOCK_serverHandshakeDTLS(SSLSocket* pSSLSock, intBoolean isWriter)
{
#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__) || defined(__ENABLE_DIGICERT_SSL_NEW_HANDSHAKE__))
    sbyte4  doRehandshake       = FALSE;
#endif
#if defined(__ENABLE_DIGICERT_SSL_NEW_HANDSHAKE__)
    sbyte4  doSessionResumption = FALSE;
#endif
    MSTATUS status = OK;
    sbyte4  available = 0;
    sbyte4 prevDtlsTimerStatus = kDtlsUnknown;

    /* handle any data pending on a send */
    if ((NULL != pSSLSock->pOutputBuffer) &&
        (!(SSL_FLAG_ENABLE_SEND_BUFFER & pSSLSock->runtimeFlags)) )
    {
        goto exit;
    }
    do
    {
        switch (DTLS_TIMER_STATE(pSSLSock))
        {
            case kDtlsPreparing:
            {
                switch (SSL_HANDSHAKE_STATE(pSSLSock))
                {

                    case kSslReceiveHelloInitState:
                    {
                        if (OK > (status = SSL_SERVER_sendServerHello(pSSLSock)))
                            goto exit;

                        if (E_NoSessionResume != pSSLSock->sessionResume)
                        {
#if defined( __ENABLE_DIGICERT_EAP_FAST__)
                            if ( E_SessionEAPFASTResume == pSSLSock->sessionResume)
                            {
                                /* need to generate master secret from PAC Key now
                                 that we have the client hello, server hello and PAC key */
                                if (OK > (status = SSL_SOCK_generateEAPFASTMasterSecret(pSSLSock)))
                                    goto exit;
                            }
#endif
                            SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloState1;
                        }
                        else
                        {
#if defined(__ENABLE_DIGICERT_TLS13__)
                            if (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion)
                            {
                                if (OK > (status = sendFinished(pSSLSock)))
                                {
                                    goto exit;
                                }
                            }

                            /* session resumed */
                            if (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion && pSSLSock->helloRetryRequest) { /* we are sending a client hello response. */
                                SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloInitState;
                                DTLS_TIMER_STATE(pSSLSock) = kDtlsSending;
                                pSSLSock->helloRetryRequest = 0;
                            }
                            else
#endif
                            {
                                SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveUntil;
                                DTLS_TIMER_STATE(pSSLSock) = kDtlsSending;
                            }
                            break;
                        }

                        /* FALL-THROUGH */;
                    }

                    case kSslReceiveHelloState1:
                    {
                        /* generate the key material here (presecret is unused and NULL) */
                        if (OK > (status = SSL_SOCK_generateKeyMaterial(pSSLSock, NULL, 0)))
                            goto exit;

                        if (OK > (status = sendChangeCipherSpec(pSSLSock)))
                            goto exit;

                        if (OK > (status = SSL_SOCK_setServerKeyMaterial(pSSLSock)))
                            goto exit;

                        /* record the existing ciphersuite for re-transmission */
                        pSSLSock->retransCipherInfo.pOldCipherSuite = pSSLSock->pActiveOwnCipherSuite;

                        pSSLSock->pActiveOwnCipherSuite = pSSLSock->pHandshakeCipherSuite;

                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloState2;

                        /* FALL-THROUGH */;
                    }

                    case kSslReceiveHelloState2:
                    {
                        if (OK > (status = sendFinished(pSSLSock)))
                            goto exit;

                        /* handshake state is now like we received the CLIENT_KEY_EXCHANGE already*/
                        SSL_REMOTE_HANDSHAKE_STATE(pSSLSock)  = SSL_CLIENT_KEY_EXCHANGE;
                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveUntil;
                        DTLS_TIMER_STATE(pSSLSock) = kDtlsSending;
                        break;
                    }
                    case kSslReceiveUntil1:
                    {
                        /* send ChangeCipherSpec and Finished only if session was not
                         resumed; they were sent before otherwise */
                        if (E_NoSessionResume != pSSLSock->sessionResume)
                        {
                            SSL_OPEN_STATE(pSSLSock) = kSslSecureSessionEstablished;
                            SSL_HANDSHAKE_STATE(pSSLSock) = kSslOpenState;
                            DTLS_TIMER_STATE(pSSLSock) = kDtlsFinished;

                            /* reset handshake message sequence number */
                            if (DTLS13_MINORVERSION < pSSLSock->sslMinorVersion)
                            {
                                pSSLSock->nextSendSeq = 0;
                                pSSLSock->nextRecvSeq = 0;
                                pSSLSock->msgBase     = pSSLSock->nextRecvSeq;
                            }

                            if (OK > (status = SSL_INTERNAL_setConnectionState(SSL_findConnectionInstance(pSSLSock), CONNECT_OPEN)))
                                goto exit;

                            if (OK > (status = SSLSOCK_doOpenUpcalls(pSSLSock)))
                                goto exit;

                            break;
                        }

#ifdef __ENABLE_DIGICERT_TLS13__
                        if (DTLS13_MINORVERSION < pSSLSock->sslMinorVersion)
#endif
                        {
                        if (OK > (status = sendChangeCipherSpec(pSSLSock)))
                            goto exit;

                        if (OK > (status = SSL_SOCK_setServerKeyMaterial(pSSLSock)))
                            goto exit;
                        }

                        /* record the existing ciphersuite for re-transmission */
                        pSSLSock->retransCipherInfo.pOldCipherSuite = pSSLSock->pActiveOwnCipherSuite;
                        pSSLSock->pActiveOwnCipherSuite = pSSLSock->pHandshakeCipherSuite;

                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveUntil2;

                        /* FALL-THROUGH */
                    }

                    case kSslReceiveUntil2:
                    {
#ifdef __ENABLE_DIGICERT_TLS13__
                        /* send ChangeCipherSpec and Finished only if session was not
                         resumed; they were sent before otherwise */
                        if (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion)
                        {
                            if (pSSLSock->roleSpecificInfo.server.hrrClientHello)
                            {
                                pSSLSock->roleSpecificInfo.server.hrrClientHello = 0;
                            }

                            pSSLSock->peerSeqnumHigh = 0x30000;
                            pSSLSock->peerSeqnum = 0;
                            pSSLSock->ownSeqnumHigh = 0x30000;/* epoch value for application data */
                            pSSLSock->ownSeqnum = 0;
                            pSSLSock->currentPeerEpoch = DTLS_OWNEPOCH(pSSLSock);/* epoch value for application data */

                            status = sendACK(pSSLSock, pSSLSock->pRecvRecords, pSSLSock->recvRecordsLen);
                            if (OK != status)
                                goto exit;

#if defined(__ENABLE_DIGICERT_TLS13_PSK__)

                            /* Calculate the master_resumption_secret only once after completing the handshake
                             * and receiving the Finished message
                             */
                            if (OK > (status = SSLSOCK_pskCalcResumptionMasterSecret(pSSLSock,
                                                pSSLSock->pHandshakeCipherSuite->pPRFHashAlgo)))
                            {
                                goto exit;
                            }

#if defined(__ENABLE_DIGICERT_TLS13_0RTT__)
                            if (1 == pSSLSock->earlyDataExtAccepted)
                            {
                                /* we moved to epoch 3, no more early data allowed */
                                pSSLSock->roleSpecificInfo.server.zeroRTT = TLS13_0RTT_SET_END_OF_EARLY_DATA_RX(pSSLSock);
                            }
                            else
#endif
                            {
                                if (pSSLSock->roleSpecificInfo.server.enableTls13SessionTickets || TRUE == pSSLSock->roleSpecificInfo.server.sendSessionTicket)
                                {
                                    ubyte4 i = 0;
                                    for (i = 0; i < pSSLSock->roleSpecificInfo.server.numOfSessionTickets; i++)
                                    {
                                        if (OK > (status = SSL_SERVER_sendNewSessionTicket(pSSLSock)))
                                            goto exit;
                                    }

                                    TIMER_unTimer((void *)pSSLSock, pSSLSock->postHandshakeState[kNewSessionTicket].msgTimer);
                                    TIMER_queueTimer((void*)pSSLSock, pSSLSock->postHandshakeState[kNewSessionTicket].msgTimer, pSSLSock->postHandshakeState[kNewSessionTicket].msgTimeout/1000, 0);
                                    /* Since the ticket was sent once, let the client request if it needs another ticket */
                                    pSSLSock->roleSpecificInfo.server.sendSessionTicket = FALSE;
                                }
                            }
#endif /* __ENABLE_DIGICERT_TLS13_PSK__ */
                        }
                        else
#endif
                        {
                            if (OK > (status = sendFinished(pSSLSock)))
                                goto exit;
                        }
                        /* For EAP */
                        available = status;

                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveUntil3;

                        /* FALL-THROUGH */
                    }
                    case kSslReceiveUntil3:
                    {
                        SSL_OPEN_STATE(pSSLSock) = kSslSecureSessionEstablished;
                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslOpenState;
                        DTLS_TIMER_STATE(pSSLSock) = kDtlsFinished;

                        /* reset handshake message sequence number */
                        if (pSSLSock->sslMinorVersion > DTLS13_MINORVERSION)
                        {
                            pSSLSock->nextSendSeq = 0;
                            pSSLSock->nextRecvSeq = 0;
                            pSSLSock->msgBase     = pSSLSock->nextRecvSeq;
                        }

                        if (OK > (status = SSL_INTERNAL_setConnectionState(SSL_findConnectionInstance(pSSLSock), CONNECT_OPEN)))
                            goto exit;

                        status = SSLSOCK_doOpenUpcalls(pSSLSock);
                        break;
                    }

                    default:
                    {
                        status = ERR_SSL_BAD_STATE;
                        break;
                    }
                }

                if (OK > status)
                    goto exit;

                break;
            }
            case kDtlsSending:
            {
                /* set retransmit timer */
                prevDtlsTimerStatus = kDtlsSending;
                if (OK > (status = TIMER_queueTimer((void*)pSSLSock, pSSLSock->dtlsHandshakeTimer, pSSLSock->dtlsHandshakeTimeout/1000, 0)))
                    goto exit;
                DTLS_TIMER_STATE(pSSLSock) = kDtlsWaiting;
                break;
            }
            case kDtlsWaiting:
            {
                switch (SSL_HANDSHAKE_STATE(pSSLSock))
                {
                    case kSslReceiveHelloInitState:
                    {
                        if (TRUE == isWriter)
                            break;

                        if (0 == pSSLSock->recordSize)                          /* do we have data to process? */
                            break;

                        /* SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloState; */
#if (defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__))
                        if (0 == pSSLSock->earlyDataExtAccepted)
#endif
                        {
                            status = sslHelloStateMachine(pSSLSock);     /* receive here */
                            if (OK > status)
                            {
                                goto exit;
                            }
                        }
#if (defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__))
                        if ((1 == pSSLSock->earlyDataExtAccepted) &&
                            (0 == TLS13_0RTT_GET_EARLY_DATA_RX(pSSLSock)))
                        {
                            status = OK;
                            SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloInitState;
                            SSL_OPEN_STATE(pSSLSock) = kSslSecureSessionEstablished;
                            goto exit;
                        }
                        if (0 == pSSLSock->earlyDataExtAccepted)
#endif
                        {
                            pSSLSock->recordSize = 0;
                        }

                        DTLS_TIMER_STATE(pSSLSock) = kDtlsPreparing;
                        break;
                    }
                    case kSslReceiveUntil:
                    {
                        if (TRUE == isWriter)
                            break;

                        if (OK > (status = dtlsHandleServerHandshakeMessages(pSSLSock)))   /* receive here */
                            goto exit;

                        status = pSSLSock->numBytesToSend;

                        if (SSL_FINISHED != SSL_REMOTE_HANDSHAKE_STATE(pSSLSock))
                        {
                            break;
                        }
                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveUntil1;
                        /* FALL-THROUGH */
                    }
                    case kSslReceiveUntil1:
                    {
                        DTLS_TIMER_STATE(pSSLSock) = kDtlsPreparing;
                        break;

                    }
                    default:
                    {
                        status = ERR_SSL_BAD_STATE;
                        break;
                    }
                }
                break;
            }
            case kDtlsFinished:
            {
                prevDtlsTimerStatus = kDtlsFinished;
                switch (SSL_HANDSHAKE_STATE(pSSLSock))
                {
                        
                    case kSslOpenState:                                         /* rehandshake support */
                    {
                        DTLSHandshakeHeader* pSHSH = (DTLSHandshakeHeader *)pSSLSock->pReceiveBuffer;
                        
                        if (TRUE == isWriter)
                            break;

                        if (pSHSH->handshakeType != SSL_CLIENT_HELLO)
                        {
                            /* NOTE: not client hello. possible duplicated handshake packet. ignore such packet */
                            /* retransmit last server message, i.e. server Finished */
                            /* no need to set timer, because this is the last flight */
                            
                            /* !!! name of this function is misleading; this is the timer callback that handles retransmission */
                            status = handshakeTimerCallbackFunc(pSSLSock, 0);
                            
                            goto exit;
                        }
#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__))
                        SSL_REMOTE_HANDSHAKE_STATE(pSSLSock) = SSL_BEGIN;
                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloInitState;
                        DTLS_TIMER_STATE(pSSLSock) = kDtlsWaiting;
                        doRehandshake = TRUE;
#endif
                        
#ifdef __ENABLE_DIGICERT_SSL_NEW_HANDSHAKE__
                        if (NULL != SSL_sslSettings()->funcPtrNewHandshakeCallback)
                            if (OK > (status = (MSTATUS)SSL_sslSettings()->funcPtrNewHandshakeCallback(SSL_findConnectionInstance(pSSLSock), &doRehandshake, &doSessionResumption)))
                                goto exit;
#endif
                        
#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__))
                        if (FALSE == doRehandshake)
#endif
                        {
                            /* ignore rehandshake message */
                            SSL_REMOTE_HANDSHAKE_STATE(pSSLSock) = SSL_BEGIN;
                            SSL_HANDSHAKE_STATE(pSSLSock) = kSslOpenState;
                            SSL_OPEN_STATE(pSSLSock) = kSslSecureSessionEstablished;
                            
                            break;
                        }
                        
#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__))
#if defined(__ENABLE_DIGICERT_CRYPTO_INTERFACE__)
                        CRYPTO_INTERFACE_MD5Init_m(MOC_HASH(pSSLSock->hwAccelCookie) pSSLSock->pMd5Ctx);
                        CRYPTO_INTERFACE_SHA1_initDigest(MOC_HASH(pSSLSock->hwAccelCookie) pSSLSock->pShaCtx);
#else
                        MD5init_HandShake(MOC_HASH(pSSLSock->hwAccelCookie) pSSLSock->pMd5Ctx);
                        SHA1_initDigestHandShake(MOC_HASH(pSSLSock->hwAccelCookie) pSSLSock->pShaCtx);
#endif
                        pSSLSock->isMutualAuthNegotiated = FALSE;
                        
                        releaseRetransmissionBuffer(pSSLSock);
                        resetRetransmissionSessionInfo(pSSLSock);
#endif
                        
                        /* FALL-THROUGH */
                        break;
                    }
                    default:
                    {
                        /* nothing to do */
                        /* status = ERR_SSL_BAD_STATE; */
                        break;
                    }
                        
                }
            }
            default:
            {
                break;
            }
        }
    } while (DTLS_TIMER_STATE(pSSLSock) == kDtlsPreparing ||
             DTLS_TIMER_STATE(pSSLSock) == kDtlsSending ||
             (prevDtlsTimerStatus == kDtlsFinished && DTLS_TIMER_STATE(pSSLSock) == kDtlsWaiting));
    
exit:
    if (OK > status)
        DEBUG_ERROR(DEBUG_SSL_TRANSPORT, (sbyte*)"SSL_SOCK_serverHandshake() returns status = ", status);
    
    if (OK <= status && available)
        status = available;
    
    return status;
}

/*------------------------------------------------------------------*/

/* starts with kDtlsWaiting with no timer */

#ifdef __ENABLE_DIGICERT_TLS13__
static MSTATUS
SSL_SOCK_serverPostHandshakeDTLS(SSLSocket* pSSLSock, PostHandshakeState *pState, intBoolean isWriter)
{
#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__) || defined(__ENABLE_DIGICERT_SSL_NEW_HANDSHAKE__))
    sbyte4  doRehandshake       = FALSE;
#endif
#if defined(__ENABLE_DIGICERT_SSL_NEW_HANDSHAKE__)
    sbyte4  doSessionResumption = FALSE;
#endif
    MSTATUS status = OK;
    ubyte2 handshakeRecLen;
    sbyte4 handshakeType;
    ubyte* pSHSH = (ubyte*) pSSLSock->pReceiveBuffer;
    /* sbyte4 prevDtlsTimerStatus = kDtlsUnknown; */

    if (NULL == pState)
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    handshakeRecLen = getMediumValue(((DTLSHandshakeHeader*)pSHSH)->handshakeSize);
    handshakeType = ((DTLSHandshakeHeader*)pSHSH)->handshakeType;

    /* handle any data pending on a send */
    if ((NULL != pSSLSock->pOutputBuffer) &&
        (!(SSL_FLAG_ENABLE_SEND_BUFFER & pSSLSock->runtimeFlags)) )
    {
        goto exit;
    }
    do
    {

        switch (pState->state)
        {
            case kDtlsPreparing:
            {
                if (pSSLSock->sendKeyUpdateResponse &&
                    !pSSLSock->keyUpdateMessageSent)
                {
                    status = SSLSOCK_sendKeyUpdateRequestDTLS(pSSLSock, 0);
                    if (OK != status)
                        goto exit;
                }
                pSSLSock->sendKeyUpdateResponse = FALSE;

                /* always send ACK for received key update */
                status = sendACK(pSSLSock, pState->pRecvRecords, pState->recvRecordsLen);
                (void) freeStateRecvRecords(pState);
                if (OK != status)
                    goto exit;

                pState->state = kDtlsSending;
                break;
            }
            case kDtlsSending:
            {
                /* set retransmit timer */
#if 0
                prevDtlsTimerStatus = kDtlsSending;
                if (OK > (status = TIMER_queueTimer((void*)pSSLSock, pSSLSock->dtlsHandshakeTimer, pSSLSock->dtlsHandshakeTimeout/1000, 0)))
                    goto exit;
#endif
                pState->state = kDtlsWaiting;
                break;
            }
            case kDtlsWaiting:
            {
                switch(handshakeType)
                {
                    case SSL_KEY_UPDATE:
                    {
                        status = processKeyUpdateRequestDTLS(pSSLSock, (ubyte *) pSSLSock->pReceiveBuffer, pSSLSock->recordSize);
                        if (OK > status)
                            goto exit;
                        pState->state = kDtlsPreparing;
                        break;
                    }
#if defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__)
                    case SSL_CERTIFICATE:
                    {
                        if (0 == pSSLSock->postHandshakeAuth)
                        {
                            status = ERR_SSL_MUTUAL_AUTHENTICATION_NOT_REQUESTED;
                            goto exit;
                        }

                        status = processCertificate(pSSLSock, pSHSH, handshakeRecLen, 0);
                        if (OK > status)
                            goto exit;

                        releaseRetransmissionBufferType(pSSLSock, pState->type);

                        status = addReceivedRecord(pSSLSock);
                        if (OK != status)
                            goto exit;

                        addToHandshakeHash(pSSLSock, (ubyte *)pSHSH,
                                        handshakeRecLen + sizeof(DTLSHandshakeHeader));
                        break;
                    }
                    case SSL_CLIENT_CERTIFICATE_VERIFY:
                    {
                        status = processCertificateVerify(pSSLSock, pSSLSock->mutualAuthKey, pSHSH, handshakeRecLen, NULL);
                        if (OK > status)
                            goto exit;

                        releaseRetransmissionBufferType(pSSLSock, pState->type);

                        status = addReceivedRecord(pSSLSock);
                        if (OK != status)
                            goto exit;

                        addToHandshakeHash(pSSLSock, (ubyte *)pSHSH,
                                        handshakeRecLen + sizeof(DTLSHandshakeHeader));
                        break;
                    }
                    case SSL_FINISHED:
                    {
                        status = processFinished(pSSLSock, pSHSH, handshakeRecLen);
                        if (OK > status)
                            goto exit;

                        releaseRetransmissionBufferType(pSSLSock, pState->type);

                        status = addReceivedRecord(pSSLSock);
                        if (OK != status)
                            goto exit;

                        status = sendACK(pSSLSock, pSSLSock->pRecvRecords, pSSLSock->recvRecordsLen);
                        (void) freeStateRecvRecords(pState);
                        if (OK != status)
                            goto exit;
                        pState->state = kDtlsFinished;
                         break;
                    }
#endif
                    default:
                        status = ERR_SSL_PROTOCOL;
                        goto exit;
                }
                break;
            }
            case kDtlsFinished:
            {
                pState->state = kDtlsWaiting;
                break;
            }
            default:
            {
                status = ERR_SSL_BAD_STATE;
                break;
            }
        }
    } while (pState->state == kDtlsPreparing ||
             pState->state == kDtlsSending);

exit:
    if (OK > status)
        DEBUG_ERROR(DEBUG_SSL_TRANSPORT, (sbyte*)"SSL_SOCK_serverHandshake() returns status = ", status);

    return status;
}
#endif

/*------------------------------------------------------------------*/
#endif /* #if (defined(__ENABLE_DIGICERT_DTLS_SERVER__)) */
#endif
