/*
 * dtlssock.inc
 *
 * DTLS implementation that overwrites sslsock.c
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


/*------------------------------------------------------------------*/
#ifndef __DTLSSOCK_INC__
#define __DTLSSOCK_INC__

#include "../common/moptions.h"
#include "../common/mtypes.h"
#include "../common/mocana.h"
#include "../crypto/hw_accel.h"

#if (defined(__ENABLE_DIGICERT_DTLS_SERVER__) || defined(__ENABLE_DIGICERT_DTLS_CLIENT__))

#include "../common/mdefs.h"
#include "../common/merrors.h"
#include "../crypto/secmod.h"
#include "../common/mstdlib.h"
#include "../common/mrtos.h"
#include "../common/mtcp.h"
#include "../common/random.h"
#include "../common/vlong.h"
#include "../common/prime.h"
#include "../common/debug_console.h"
#include "../common/sizedbuffer.h"
#include "../common/mem_pool.h"
#include "../common/memory_debug.h"
#include "../crypto/crypto.h"
#include "../crypto/md5.h"
#include "../crypto/sha1.h"
#include "../crypto/sha256.h"
#include "../crypto/sha512.h"
#include "../crypto/rsa.h"
#include "../crypto/primefld.h"
#include "../crypto/primeec.h"
#include "../crypto/pubcrypto.h"
#include "../crypto/des.h"
#include "../crypto/three_des.h"
#include "../crypto/rc4algo.h"
#include "../crypto/aes.h"
#include "../crypto/nil.h"
#include "../crypto/hmac.h"
#include "../crypto/dh.h"
#include "../crypto/ca_mgmt.h"
#include "../harness/harness.h"
/* certificate business */
#include "../common/absstream.h"
#include "../common/memfile.h"
#include "../common/tree.h"
#include "../asn1/parseasn1.h"
#include "../asn1/parsecert.h"
#include "../ssl/ssl.h"
#include "../dtls/dtls.h"
#include "../ssl/sslsock.h"
#include "../ssl/sslsock_priv.h"
#include "../common/timer.h"
/* the ECDHE ECDSA signature is a DER encoded ASN1. sequence ... */
#if ( defined(__ENABLE_DIGICERT_SSL_ECDHE_SUPPORT__))
#include "../asn1/derencoder.h"
#endif

#ifdef __ENABLE_DIGICERT_TLS13__
typedef struct _RecordListNode
{
    ubyte4 seqnumHigh; /* first two bytes are epoch */
    ubyte4 seqnum;
    struct _RecordListNode *pNext;

} RecordListNode;
#endif

/*------------------------------------------------------------------*/
static void    reorderDTLSRecordHeader(ubyte *in, ubyte *out);
static void    clearRetransmissionSessionInfo(SSLSocket *pSSLSock);
#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__))
static MSTATUS resetRetransmissionSessionInfo(SSLSocket *pSSLSock);
#endif
static MSTATUS releaseRetransmissionBuffer(SSLSocket *pSSLSock);
static MSTATUS sendDataDTLS(SSLSocket* pSSLSock, ubyte protocol, const sbyte* data, sbyte4 dataSize, intBoolean skipEmptyMesg);
#ifdef __ENABLE_DIGICERT_TLS13__
static MSTATUS releaseRetransmissionBufferType(SSLSocket *pSSLSock, ubyte4 type);
static MSTATUS maskRecordNumber(SSLSocket *pSSLSock, ubyte *pIn, ubyte4 len, ubyte *pCiphertext, intBoolean isEnc);
static MSTATUS sendDataDTLS13(SSLSocket* pSSLSock, ubyte protocol, const sbyte* data, sbyte4 dataSize, intBoolean skipEmptyMesg);
#endif
static MSTATUS setSeqNum(DTLSRecordHeader *pSRH, ubyte4 seqNumHigh, ubyte4 seqNum);
static MSTATUS antiReplay(SSLSocket *pSSLSock, intBoolean commit);

/*------------------------------------------------------------------*/

static void
reorderDTLSRecordHeader(ubyte *in, ubyte *out)
{
    /* in  buffer format: <record_type: 1 byte><version: 2 bytes><epoch: 2 bytes><sequence_number: 6 bytes> ... */
    /* out buffer format: <epoch: 2 bytes><sequence_number: 6 bytes><record_type: 1 byte><version: 2 bytes> ... */

    DIGI_MEMCPY(out, in + 3, 8);
    out[8]  = in[0];
    out[9]  = in[1];
    out[10] = in[2];
    DIGI_MEMCPY(out + 11, in + 11, sizeof(DTLSRecordHeader) - 11);
}


/*------------------------------------------------------------------*/

static void
clearRetransmissionSessionInfo(SSLSocket *pSSLSock)
{
    DIGI_MEMSET(pSSLSock->retransCipherInfo.oldMACSecret, 0x0, SSL_MAXMACSECRETSIZE);

    if (pSSLSock->retransCipherInfo.deleteOldBulkCtx && pSSLSock->retransCipherInfo.pOldCipherSuite)
    {
        if (pSSLSock->retransCipherInfo.oldBulkCtx)
        {
            pSSLSock->retransCipherInfo.pOldCipherSuite->pCipherAlgo->deleteCtxFunc(MOC_SYM(pSSLSock->hwAccelCookie) &(pSSLSock->retransCipherInfo.oldBulkCtx));
            pSSLSock->retransCipherInfo.oldBulkCtx = 0;
        }
    }
}

#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__))
static MSTATUS
resetRetransmissionSessionInfo(SSLSocket *pSSLSock)
{
    BulkCtx ctxToSave        = pSSLSock->server ? pSSLSock->serverBulkCtx   : pSSLSock->clientBulkCtx;
    ubyte*  pMACSecretToSave = pSSLSock->server ? pSSLSock->serverMACSecret : pSSLSock->clientMACSecret;

    if (ctxToSave == pSSLSock->retransCipherInfo.oldBulkCtx)
        return OK;

    pSSLSock->oldSeqnumHigh      = pSSLSock->ownSeqnumHigh;
    pSSLSock->oldSeqnum          = pSSLSock->ownSeqnum;

    if (pSSLSock->retransCipherInfo.pOldCipherSuite && pSSLSock->retransCipherInfo.oldBulkCtx)
    {
        pSSLSock->retransCipherInfo.pOldCipherSuite->pCipherAlgo->deleteCtxFunc(MOC_SYM(pSSLSock->hwAccelCookie) &(pSSLSock->retransCipherInfo.oldBulkCtx));
        pSSLSock->retransCipherInfo.oldBulkCtx = 0;
        pSSLSock->retransCipherInfo.deleteOldBulkCtx = FALSE;
    }

    pSSLSock->retransCipherInfo.pOldCipherSuite = pSSLSock->pActiveOwnCipherSuite;
    pSSLSock->retransCipherInfo.oldBulkCtx      = ctxToSave;

    if (NULL != pMACSecretToSave)
    {
        DIGI_MEMCPY(pSSLSock->retransCipherInfo.oldMACSecret, pMACSecretToSave, pSSLSock->pActiveOwnCipherSuite->pCipherAlgo->getFieldFunc(Hash_Size));
    }

    return OK;
}
#endif

/*------------------------------------------------------------------*/

static void
updateRetransBufferRecordSequenceNum(SSLSocket *pSSLSock, ubyte *pBuf, ubyte4 bufSize)
{
    ubyte* pSRHBuf = pBuf;
    ubyte4 recordSize;

    /* update record header sequence numbers in retransmission buffer */
    while(bufSize >= (pSRHBuf - pBuf + sizeof(DTLSRecordHeader)))
    {
        setSeqNum((DTLSRecordHeader*)pSRHBuf, pSSLSock->ownSeqnumHigh, pSSLSock->ownSeqnum);

        /* update sequence_number; careful not to change epoch in ownSeqnumHigh */
        /* No need to check if overflow occured as this only occurs during the handshake phase */
        if (0 == (++pSSLSock->ownSeqnum))
            pSSLSock->ownSeqnumHigh = (pSSLSock->ownSeqnumHigh & 0xffff0000) | ((pSSLSock->ownSeqnumHigh + 1) & 0xffff);

        recordSize = getShortValue(((DTLSRecordHeader*)pSRHBuf)->recordLength);

        /* skip to next record */
        pSRHBuf =  pSRHBuf + sizeof(DTLSRecordHeader) + recordSize;
    }
}

#ifdef __ENABLE_DIGICERT_TLS13__
static MSTATUS
handshakeTimerCallbackFuncDTLS13(void *s, ubyte* type, int postType)
{
    MSTATUS          status             = OK;
    SSLSocket       *pSSLSock           = (SSLSocket *)s;
    ubyte4           currentSeqnumHigh  = pSSLSock->ownSeqnumHigh;
    ubyte4           currentSeqnum      = pSSLSock->ownSeqnum;
    const CipherSuiteInfo *pCurrentOwnCipher  = pSSLSock->pActiveOwnCipherSuite;
    BulkCtx          currentBulkCtx     = (pSSLSock->server) ? pSSLSock->serverBulkCtx     : pSSLSock->clientBulkCtx;
    ubyte*           pCurrentMACSecret  = (pSSLSock->server) ? pSSLSock->serverMACSecret   : pSSLSock->clientMACSecret;
    BulkCtx*         pActiveBulkCtx     = (pSSLSock->server) ? &pSSLSock->serverBulkCtx    : &pSSLSock->clientBulkCtx;
    ubyte**          ppActiveMACSecret  = (pSSLSock->server) ? &pSSLSock->serverMACSecret  : &pSSLSock->clientMACSecret;
    ubyte4           i;
    ubyte*           pBuf;
    ubyte4           bufSize;
    intBoolean       haveDataToSend = FALSE;

    if (kMainHandshake == postType)
    {
        if (OK > (status = TIMER_unTimer((void*)pSSLSock, pSSLSock->dtlsHandshakeTimer)))
            goto exit;
    }
    else if (kNewSessionTicket == postType)
    {
        if (OK > (status = TIMER_unTimer((void*)pSSLSock, pSSLSock->postHandshakeState[kNewSessionTicket].msgTimer)))
            goto exit;
    }
    else if (kKeyUpdate == postType)
    {
        if (OK > (status = TIMER_unTimer((void*)pSSLSock, pSSLSock->postHandshakeState[kKeyUpdate].msgTimer)))
            goto exit;
    }
    else if (kCertificateRequest == postType)
    {
        if (OK > (status = TIMER_unTimer((void*)pSSLSock, pSSLSock->postHandshakeState[kCertificateRequest].msgTimer)))
            goto exit;
    }

    pSSLSock->isRetransmit = TRUE;

    if (0 < pSSLSock->numBytesToSend)
    {
        ubyte *output;

        output = MALLOC(pSSLSock->numBytesToSend);
        if (NULL == output)
        {
            status = ERR_MEM_ALLOC_FAIL;
            goto exit;
        }

        DIGI_MEMCPY(output, pSSLSock->pOutputBuffer, pSSLSock->numBytesToSend);
        if (NULL != pSSLSock->pOutputBufferBase)
            FREE(pSSLSock->pOutputBufferBase);
        pSSLSock->outputBufferSize  = pSSLSock->numBytesToSend;
        pSSLSock->pOutputBufferBase = output;
        pSSLSock->pOutputBuffer     = pSSLSock->pOutputBufferBase;
    }
    else 
    {
        if (NULL != pSSLSock->pOutputBufferBase)
            FREE(pSSLSock->pOutputBufferBase);

        pSSLSock->pOutputBufferBase = NULL;
        pSSLSock->pOutputBuffer     = NULL;
        pSSLSock->outputBufferSize  = 0;
        pSSLSock->numBytesToSend    = 0;

    }

    for (i = 0; i < MAX_HANDSHAKE_MESG_IN_FLIGHT; i++)
    {
        ubyte recordType = 0;

        if (NULL == pSSLSock->retransBuffers[i].pData)
            continue;

        if (kNewSessionTicket == postType && pSSLSock->retransBuffers[i].handshakeType != kNewSessionTicket)
            continue;
        else if (kKeyUpdate == postType && pSSLSock->retransBuffers[i].handshakeType != kKeyUpdate)
            continue;
        else if (kCertificateRequest == postType && pSSLSock->retransBuffers[i].handshakeType != kCertificateRequest)
            continue;
        else if (kMainHandshake == postType && pSSLSock->retransBuffers[i].handshakeType != kMainHandshake)
            continue;

        if (pSSLSock->retransBuffers[i].epoch == DTLS_OWNEPOCH(pSSLSock))
        {
            /* use current keys */
            pSSLSock->pActiveOwnCipherSuite = pCurrentOwnCipher;
            *pActiveBulkCtx                 = currentBulkCtx;
            *ppActiveMACSecret              = pCurrentMACSecret;
            /* seqnum already set */
            haveDataToSend = TRUE;
        }
        else if (pSSLSock->retransBuffers[i].epoch >= 2 &&
            pSSLSock->retransBuffers[i].epoch == pSSLSock->oldSeqnumHigh >> 16)
        {
            /* use old keys */
            pSSLSock->pActiveOwnCipherSuite = pSSLSock->retransCipherInfo.pOldCipherSuite;
            *pActiveBulkCtx                 = pSSLSock->retransCipherInfo.oldBulkCtx;
            *ppActiveMACSecret              = pSSLSock->retransCipherInfo.oldMACSecret;

            /* make copy of original values */
            currentSeqnumHigh  = pSSLSock->ownSeqnumHigh;
            currentSeqnum      = pSSLSock->ownSeqnum;

            pSSLSock->ownSeqnumHigh = pSSLSock->oldSeqnumHigh;
            pSSLSock->ownSeqnum     = pSSLSock->oldSeqnum;
            haveDataToSend = TRUE;
        }
        else
        {
            /* if the message is not a serverHello from server, we went to free it. */
            if (!pSSLSock->server || pSSLSock->retransBuffers[i].length < sizeof(DTLSRecordHeader) + 1 ||
                SSL_HANDSHAKE != pSSLSock->retransBuffers[i].pData[0] ||
                SSL_SERVER_HELLO !=  pSSLSock->retransBuffers[i].pData[sizeof(DTLSRecordHeader)])
            {
                RecordListNodePtr pRecords;
                /* free */ 
                if (NULL != pSSLSock->retransBuffers[i].pData)
                    FREE(pSSLSock->retransBuffers[i].pData);

                pSSLSock->retransBuffers[i].pData       = NULL;
                pSSLSock->retransBuffers[i].length      = 0;
                pSSLSock->retransBuffers[i].recordType  = 0;

                pSSLSock->retransBuffers[i].handshakeType = 0;
                while (pSSLSock->retransBuffers[i].pRecordNodeList)
                {
                    pRecords = pSSLSock->retransBuffers[i].pRecordNodeList;
                    pSSLSock->retransBuffers[i].pRecordNodeList = pSSLSock->retransBuffers[i].pRecordNodeList->pNext;
                    pRecords->pNext = NULL;
                    DIGI_FREE((void **) &pRecords);
                }
            }
        }

        recordType = pSSLSock->retransBuffers[i].recordType;
        pBuf       = pSSLSock->retransBuffers[i].pData;
        bufSize    = pSSLSock->retransBuffers[i].length;

        if (!pSSLSock->pActiveOwnCipherSuite
#if defined(__ENABLE_DIGICERT_TLS13__)
            || (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion && (bufSize >= sizeof(DTLSRecordHeader) + 1)
            && ((SSL_HANDSHAKE == *pBuf && SSL_SERVER_HELLO ==  *(pBuf + sizeof(DTLSRecordHeader)))
            ||  (SSL_HANDSHAKE == *pBuf && SSL_CLIENT_HELLO ==  *(pBuf + sizeof(DTLSRecordHeader)))))
#endif
        )
        {
#if defined(__ENABLE_DIGICERT_TLS13__)
            if (bufSize < sizeof(DTLSRecordHeader) + 1 || SSL_HANDSHAKE != *pBuf ||
                (SSL_SERVER_HELLO !=  *(pBuf + sizeof(DTLSRecordHeader)) && SSL_CLIENT_HELLO !=  *(pBuf + sizeof(DTLSRecordHeader))))
            {
                /* if this is DTLS 1.3 and the message is NOT a hello message,
                 * then the message is suppose to be encrypted. */
                status = ERR_DTLS_SEND_BUFFER;
                goto exit;
            }
#endif
            /* retransmit clear text handshake messages */
            /* pBuf format: <record 1><record 2>...<record N> */

            ubyte* output;

            updateRetransBufferRecordSequenceNum(pSSLSock, pBuf, bufSize);

            output = MALLOC(pSSLSock->outputBufferSize + bufSize);

            if (NULL == output)
            {
                status = ERR_MEM_ALLOC_FAIL;
                goto exit;
            }

            if (pSSLSock->outputBufferSize > 0)
            {
               DIGI_MEMCPY(output,  pSSLSock->pOutputBufferBase, pSSLSock->outputBufferSize);
               FREE(pSSLSock->pOutputBufferBase);
            }

            DIGI_MEMCPY(output + pSSLSock->outputBufferSize, pBuf, bufSize);

            pSSLSock->outputBufferSize += bufSize;
            pSSLSock->pOutputBufferBase = output;
            pSSLSock->pOutputBuffer     = pSSLSock->pOutputBufferBase;
            pSSLSock->numBytesToSend    = pSSLSock->outputBufferSize;

        } else
        {
            /* retransmit encrypted handshake messages */
            /* pBuf format: <hanshake_header: 12 bytes><handshake_body> */

            /* update record seqNumber, apply MAC and encryption */
#ifdef __ENABLE_DIGICERT_TLS13__
            if (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion)
            {
                RecordListNodePtr pNode;
                if (OK > (status = sendDataDTLS13(pSSLSock, recordType, (const sbyte *)pBuf, bufSize, TRUE)))
                    goto exit;

                status = DIGI_MALLOC((void **) &pNode, sizeof(*pNode));
                if (OK != status)
                    goto exit;

                pNode->seqnumHigh = pSSLSock->ownSeqnumHigh;
                pNode->seqnum     = pSSLSock->ownSeqnum - 1; /* ownSeqnum was increased in sendDataDTLS13, use the previous one */
                if (0xffffffffUL == pNode->seqnum)
                    pNode->seqnumHigh--;

                pNode->pNext = pSSLSock->retransBuffers[i].pRecordNodeList;
                pSSLSock->retransBuffers[i].pRecordNodeList = pNode;
            }
#endif
        }

        if (pSSLSock->retransBuffers[i].epoch >= 2 &&
            pSSLSock->retransBuffers[i].epoch == pSSLSock->oldSeqnumHigh >> 16)
        {
            /* we want to revert the ciphersuite and cipher info to current epoch values */
            pSSLSock->pActiveOwnCipherSuite = pCurrentOwnCipher;
            *pActiveBulkCtx                 = currentBulkCtx;
            *ppActiveMACSecret              = pCurrentMACSecret;

            /* update old* with new values */
            pSSLSock->oldSeqnumHigh = pSSLSock->ownSeqnumHigh;
            pSSLSock->oldSeqnum     = pSSLSock->ownSeqnum;

            /* replace with original values */
            pSSLSock->ownSeqnumHigh = currentSeqnumHigh;
            pSSLSock->ownSeqnum     = currentSeqnum;
        }
    }

    /*
     * RFC 4347 Section 4.2.4.1:
     * Implementations SHOULD use an initial timer value of 1 second
     * and double the value at each retransmission, up to no less than
     * the RFC 2988 maximum of 60 seconds.
     */
    if(haveDataToSend)
    {
        if (kMainHandshake == postType)
        {
            pSSLSock->dtlsHandshakeTimeout = 2 * pSSLSock->dtlsHandshakeTimeout;

            /* reset timer */
            if (OK > (status = TIMER_queueTimer((void*)pSSLSock, pSSLSock->dtlsHandshakeTimer, pSSLSock->dtlsHandshakeTimeout/1000, 0)))
                goto exit;
        }
        else if (kNewSessionTicket == postType)
        {
            pSSLSock->postHandshakeState[kNewSessionTicket].msgTimeout = 2 * pSSLSock->postHandshakeState[kNewSessionTicket].msgTimeout;

            /* reset timer */
            if (OK > (status = TIMER_queueTimer((void*)pSSLSock, pSSLSock->postHandshakeState[kNewSessionTicket].msgTimer,
                pSSLSock->postHandshakeState[kNewSessionTicket].msgTimeout/1000, 0)))
                goto exit;
        }
        else if (kKeyUpdate == postType)
        {
            pSSLSock->postHandshakeState[kKeyUpdate].msgTimeout = 2 * pSSLSock->postHandshakeState[kKeyUpdate].msgTimeout;

            /* reset timer */
            if (OK > (status = TIMER_queueTimer((void*)pSSLSock, pSSLSock->postHandshakeState[kKeyUpdate].msgTimer,
                pSSLSock->postHandshakeState[kKeyUpdate].msgTimeout/1000, 0)))
                goto exit;
        }
        else if (kCertificateRequest == postType)
        {
            pSSLSock->postHandshakeState[kCertificateRequest].msgTimeout = 2 * pSSLSock->postHandshakeState[kCertificateRequest].msgTimeout;

            /* reset timer */
            if (OK > (status = TIMER_queueTimer((void*)pSSLSock, pSSLSock->postHandshakeState[kCertificateRequest].msgTimer,
                pSSLSock->postHandshakeState[kCertificateRequest].msgTimeout/1000, 0)))
                goto exit;
        }
    }

exit:

    *pActiveBulkCtx                 = currentBulkCtx;
    *ppActiveMACSecret              = pCurrentMACSecret;
    pSSLSock->pActiveOwnCipherSuite = pCurrentOwnCipher;

    pSSLSock->isRetransmit           = FALSE;

    return status;
}

static MSTATUS
handshakeTimerCertificateCallbackFunc(void *s, ubyte* type)
{
    return handshakeTimerCallbackFuncDTLS13(s, type, kCertificateRequest);
}

static MSTATUS
handshakeTimerKeyUpdateCallbackFunc(void *s, ubyte* type)
{
    return handshakeTimerCallbackFuncDTLS13(s, type, kKeyUpdate);
}

static MSTATUS
handshakeTimerNewSessionCallbackFunc(void *s, ubyte* type)
{
    return handshakeTimerCallbackFuncDTLS13(s, type, kNewSessionTicket);
}
#endif /* __ENABLE_DIGICERT_TLS13__ */

/*------------------------------------------------------------------*/

/* the handshake timer callback function is responsible for
 * retransmission of last flight of handshake messages */
static MSTATUS
handshakeTimerCallbackFuncEx(void *s, ubyte* type)
{
    MSTATUS          status             = OK;
    SSLSocket       *pSSLSock           = (SSLSocket *)s;
    ubyte4           currentSeqnumHigh  = pSSLSock->ownSeqnumHigh;
    ubyte4           currentSeqnum      = pSSLSock->ownSeqnum;
    const CipherSuiteInfo *pCurrentOwnCipher  = pSSLSock->pActiveOwnCipherSuite;
    BulkCtx          currentBulkCtx     = (pSSLSock->server) ? pSSLSock->serverBulkCtx     : pSSLSock->clientBulkCtx;
    ubyte*           pCurrentMACSecret  = (pSSLSock->server) ? pSSLSock->serverMACSecret   : pSSLSock->clientMACSecret;
    BulkCtx*         pActiveBulkCtx     = (pSSLSock->server) ? &pSSLSock->serverBulkCtx    : &pSSLSock->clientBulkCtx;
    ubyte**          ppActiveMACSecret  = (pSSLSock->server) ? &pSSLSock->serverMACSecret  : &pSSLSock->clientMACSecret;
    ubyte4           i;
    ubyte*           pBuf;
    ubyte4           bufSize;

    if (OK > (status = TIMER_unTimer((void*)pSSLSock, pSSLSock->dtlsHandshakeTimer)))
        goto exit;

    /* return if nothing to send */
    if (NULL == pSSLSock->retransBuffers[0].pData)
        return OK;

    pSSLSock->isRetransmit = TRUE;

    pSSLSock->pActiveOwnCipherSuite = pSSLSock->retransCipherInfo.pOldCipherSuite;
    *pActiveBulkCtx                 = pSSLSock->retransCipherInfo.oldBulkCtx;
    *ppActiveMACSecret              = pSSLSock->retransCipherInfo.oldMACSecret;

    if (pSSLSock->ownSeqnumHigh >> 16 != pSSLSock->oldSeqnumHigh >> 16)
    {
        pSSLSock->ownSeqnumHigh = pSSLSock->oldSeqnumHigh;
        pSSLSock->ownSeqnum     = pSSLSock->oldSeqnum;
    }

    if (NULL != pSSLSock->pOutputBufferBase)
        FREE(pSSLSock->pOutputBufferBase);

    pSSLSock->pOutputBufferBase = NULL;
    pSSLSock->pOutputBuffer     = NULL;
    pSSLSock->outputBufferSize  = 0;
    pSSLSock->numBytesToSend    = 0;

    for (i = 0; i < MAX_HANDSHAKE_MESG_IN_FLIGHT; i++)
    {
        ubyte recordType = 0;

        if (NULL == pSSLSock->retransBuffers[i].pData)
            break;

        recordType = pSSLSock->retransBuffers[i].recordType;
        pBuf       = pSSLSock->retransBuffers[i].pData;
        bufSize    = pSSLSock->retransBuffers[i].length;

        if (!pSSLSock->pActiveOwnCipherSuite)
        {
            /* retransmit clear text handshake messages */
            /* pBuf format: <record 1><record 2>...<record N> */

            ubyte* output;

            updateRetransBufferRecordSequenceNum(pSSLSock, pBuf, bufSize);

            output = MALLOC(pSSLSock->outputBufferSize + bufSize);

            if (NULL == output)
            {
                status = ERR_MEM_ALLOC_FAIL;
                goto exit;
            }

            if (pSSLSock->outputBufferSize > 0)
            {
               DIGI_MEMCPY(output,  pSSLSock->pOutputBufferBase, pSSLSock->outputBufferSize);
               FREE(pSSLSock->pOutputBufferBase);
            }

            DIGI_MEMCPY(output + pSSLSock->outputBufferSize, pBuf, bufSize);

            pSSLSock->outputBufferSize += bufSize;
            pSSLSock->pOutputBufferBase = output;
            pSSLSock->pOutputBuffer     = pSSLSock->pOutputBufferBase;
            pSSLSock->numBytesToSend    = pSSLSock->outputBufferSize;

        } else
        {
            /* retransmit encrypted handshake messages */
            /* pBuf format: <hanshake_header: 12 bytes><handshake_body> */

            /* update record seqNumber, apply MAC and encryption */
            if (OK > (status = sendDataDTLS(pSSLSock, recordType, (const sbyte *)pBuf, bufSize, TRUE)))
                goto exit;
        }

        if (SSL_CHANGE_CIPHER_SPEC == recordType)
        {
            if (currentSeqnumHigh >> 16 != pSSLSock->oldSeqnumHigh >> 16)
            {
                pSSLSock->oldSeqnumHigh = pSSLSock->ownSeqnumHigh;
                pSSLSock->oldSeqnum     = pSSLSock->ownSeqnum;
                pSSLSock->ownSeqnumHigh = currentSeqnumHigh;
                pSSLSock->ownSeqnum     = currentSeqnum;
            }

            *pActiveBulkCtx                 = currentBulkCtx;
            *ppActiveMACSecret              = pCurrentMACSecret;
            pSSLSock->pActiveOwnCipherSuite = pCurrentOwnCipher;
        }
    }

    /*
     * RFC 4347 Section 4.2.4.1:
     * Implementations SHOULD use an initial timer value of 1 second
     * and double the value at each retransmission, up to no less than
     * the RFC 2988 maximum of 60 seconds.
     */
    pSSLSock->dtlsHandshakeTimeout = 2 * pSSLSock->dtlsHandshakeTimeout;

    /* reset timer */
    if (OK > (status = TIMER_queueTimer((void*)pSSLSock, pSSLSock->dtlsHandshakeTimer, pSSLSock->dtlsHandshakeTimeout/1000, 0)))
        goto exit;

exit:
    if (pSSLSock->ownSeqnumHigh >> 16 == pSSLSock->oldSeqnumHigh >> 16)
    {
        pSSLSock->oldSeqnumHigh = pSSLSock->ownSeqnumHigh;
        pSSLSock->oldSeqnum     = pSSLSock->ownSeqnum;
    }
    else if (currentBulkCtx != *pActiveBulkCtx)
    {
        pSSLSock->oldSeqnumHigh = pSSLSock->ownSeqnumHigh;
        pSSLSock->oldSeqnum     = pSSLSock->ownSeqnum;
        pSSLSock->ownSeqnumHigh = currentSeqnumHigh;
        pSSLSock->ownSeqnum     = currentSeqnum;
    }

    *pActiveBulkCtx                 = currentBulkCtx;
    *ppActiveMACSecret              = pCurrentMACSecret;
    pSSLSock->pActiveOwnCipherSuite = pCurrentOwnCipher;

    pSSLSock->isRetransmit           = FALSE;

    return status;
}

static MSTATUS
handshakeTimerCallbackFunc(void *s, ubyte* type)
{
    SSLSocket *pSSLSock = (SSLSocket *)s;
#ifdef __ENABLE_DIGICERT_TLS13__
    if (pSSLSock->sslMinorVersion == DTLS13_MINORVERSION)
    {
        return handshakeTimerCallbackFuncDTLS13(s, type, kMainHandshake);
    }
    else
#endif
    {
        return handshakeTimerCallbackFuncEx(s, type);
    }
}

#ifdef __ENABLE_DIGICERT_TLS13__
static MSTATUS
freeMsgBufferDescrRecords(msgBufferDescr *pMsg)
{
    MSTATUS status;
    RecordListNode *pNode;

    if ((NULL == pMsg) || (NULL == pMsg->pRecordNodeList))
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    pNode = pMsg->pRecordNodeList;

    while(pNode)
    {
        pMsg->pRecordNodeList = pMsg->pRecordNodeList->pNext;
        (void)DIGI_FREE((void**)&pNode);
        pNode = pMsg->pRecordNodeList;
    }
    status = OK;
exit:
    return status;
}
#endif

/*------------------------------------------------------------------*/

/* This routine does reassembly of fragmented handshake messages.
 * Called when a new fragment is available in pSSLSock->pReceiveBuffer.
 * Reference: for algorithm, please see RFC 815
 * Assumption: hole is always greater than 8 bytes.
 * This is so that we can implement the hole management in the holes themselves.
 *
 * If on return pMsgBuffer->firstHoleOffset == 65535, no more holes, message complete.
 * buffer has SHSH in front of it. (need to copy the first fragment's header there.)
 */
extern MSTATUS defragment(SSLSocket *pSSLSock, intBoolean isPostHandshake)
{
    sbyte*  pMsg    = pSSLSock->pReceiveBuffer;
    ubyte2  msgSeq;
    ubyte2  msgLen;
    MSTATUS status  = OK;
    DTLSHandshakeHeader* pSHSH = (DTLSHandshakeHeader *)pMsg;
    DTLSHandshakeHeader *pSHSHTemp;
    /* the actual number used below doesn't matter, as long as we use it consistently */
    msgBufferDescr *pMsgBuffer = NULL;
    ubyte *data;
    ubyte2 fragFirst= 0;
    ubyte2 fragLast= 0;
    ubyte2 holeFirst;
    ubyte2 holeLast;
    ubyte2 prevHoleFirst;
    ubyte2 nextHoleFirst;
    ubyte2 start;
    ubyte2 end;
    ubyte *buffer;
    ubyte4 headerSize = sizeof(DTLSRecordHeader) + sizeof(DTLSHandshakeHeader);

#ifdef __ENABLE_DIGICERT_TLS13__
    if (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion)
    {
        headerSize = DTLS13_MOC_RECORD_HEADER_LEN + sizeof(DTLSHandshakeHeader);
    }
#endif

    /* NOTE: one may think an optimization is if there is one fragment only,
     * don't allocate memory, instead save the original message
     * but in reality this is not feasible, because packets can be reordered.
     * we need to buffer the packets until they are in the right order for use.
     */

    if (pSSLSock->recordSize < sizeof(DTLSHandshakeHeader))
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }
    if (getMediumValue(pSHSH->fragLength) >
        pSSLSock->recordSize - sizeof(DTLSHandshakeHeader))
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

    msgSeq = getShortValue(pSHSH->msgSeq);
    msgLen = getMediumValue(pSHSH->handshakeSize);

    /* possibly due to out-of-ordered packets (and it's encrypted) or message too big
     * drop the packet
     */
    if (msgLen > SSL_RECORDSIZE-headerSize)
        goto exit;

    if (msgLen > 0)
    {
        ubyte2 fragLen = getMediumValue(pSHSH->fragLength);
        
        fragFirst = getMediumValue(pSHSH->fragOffset);
        
        if (fragLen > (65535 - fragFirst))
        {
            /* impossible length, drop the packet */
            goto exit;
        }
        
        fragLast = fragFirst + fragLen - 1;

        /* packet sanity check, fragLast+1 <= msgLen
         * this would guard against buffer overrun bug
         */
        if (fragLast+1 > msgLen)
        {
            /* potential buffer overflow attack, drop the packet */
            goto exit;
        }
    }

    if ((pSSLSock->peerSeqnumHigh >> 16) != pSSLSock->currentPeerEpoch)
    {
        /* discard retransmitted records */
        goto exit;
    }
    else
    {
        if (
#ifdef __ENABLE_DIGICERT_TLS13__
            pSSLSock->sslMinorVersion > DTLS13_MINORVERSION &&
#endif
            pSSLSock->receivedFinished && (SSL_FINISHED == pSHSH->handshakeType))
        {
            /* discard retransmitted Finished */
            goto exit;
        }
    }

    /* NOTE: if we received a duplicate message. It is likely the result
     * of timer expiry on the peer, and therefore suggests that part of
     * one's previous flight was lost.
     */
    if (msgSeq < pSSLSock->nextRecvSeq)
    {
        /* duplicate message. discard */

        /* don't retransmit if time elapsed from last retransmit is
         * less than half of retransmission timer */
        ubyte4 msDiff;
        if (OK > (status = TIMER_getTimerElapsed(pSSLSock, pSSLSock->dtlsHandshakeTimer, &msDiff)))
            goto exit;

        msDiff = msDiff << 1;
        if (pSSLSock->dtlsHandshakeTimeout > msDiff)
        {
            goto exit;      /* no, it's not time yet */
        }

        /* rules for retransmission:
         * 1. if session resume &&  msgSeq < expected, retransmit;
         * 2. if server && msgSeq == 0 &&  msgSeq < expected, retransmit;
         * 3. if client, && remote handshake state == SERVER_HELLO_DONE && msgSeq < expected, retransmit;
         * for details, see rfc4347, section 4.2.4
         */
        if ((DTLS13_MINORVERSION < pSSLSock->sslMinorVersion && (E_NoSessionResume == pSSLSock->sessionResume) &&
            ((pSSLSock->server && (0 == msgSeq)) ||
            (!pSSLSock->server && (SSL_SERVER_HELLO_DONE == SSL_REMOTE_HANDSHAKE_STATE(pSSLSock))))) ||
            (E_NoSessionResume != pSSLSock->sessionResume))

        {
            /* retransmit */
            status = handshakeTimerCallbackFunc(pSSLSock, 0);
        }

        goto exit;
    }

    /* check array range */
    if ((msgSeq < pSSLSock->msgBase) || (MAX_HANDSHAKE_MESG_IN_FLIGHT <= (msgSeq - pSSLSock->msgBase)))
        goto exit;


    if (!isPostHandshake)
    {
        /* receiving an expected packet means our sending is successfully received in full on the peer
        * so remove timer; cleanup the retransmit buffer */
        if (OK > (status = TIMER_unTimer((void*)pSSLSock, pSSLSock->dtlsHandshakeTimer)))
            goto exit;
        releaseRetransmissionBuffer(pSSLSock);
    }

    pMsgBuffer = &pSSLSock->msgBufferDescrs[msgSeq-pSSLSock->msgBase];

    if (NULL == pMsgBuffer->ptr)
    {
        ubyte4 bufLen;

        /* !!! need 8 extra bytes at end of buffer for hole values */
        bufLen = 8 + msgLen + sizeof(DTLSHandshakeHeader);

        if ( NULL == (pMsgBuffer->ptr = MALLOC(bufLen)) )
        {
            status = ERR_MEM_ALLOC_FAIL;
            goto exit;
        }

        DIGI_MEMSET(pMsgBuffer->ptr, 0x0, bufLen);
#if defined(__ENABLE_DIGICERT_TLS13__)
        pMsgBuffer->pRecordNodeList = NULL;
#endif

        pMsgBuffer->recordSize = msgLen + sizeof(DTLSHandshakeHeader);
        buffer = pMsgBuffer->ptr;

        /* copy handshake header to beginning of buffer */
        DIGI_MEMCPY(buffer, pSHSH, sizeof(DTLSHandshakeHeader));
        pSHSHTemp = (DTLSHandshakeHeader*)buffer;
        setMediumValue(pSHSHTemp->fragOffset, 0);
        setMediumValue(pSHSHTemp->fragLength, msgLen);

        if (msgLen == 0)
        {
            pMsgBuffer->firstHoleOffset = 65535;
            goto exit;
        }

        /* set fragLength as if the whole message is sent in one fragment */
        buffer += sizeof(DTLSHandshakeHeader);

        /* initialize the holes */
        pMsgBuffer->firstHoleOffset = 0;
        setShortValue(buffer, 0); /* hole.first */
        setShortValue(buffer+2, msgLen-1); /* hole.last */
        setShortValue(buffer+4, 65535); /* nextHoleFirst */
    }
    else
    {
        ubyte4 allocMsgLen;

        pSHSHTemp = (DTLSHandshakeHeader*)pMsgBuffer->ptr;
        allocMsgLen = getMediumValue(pSHSHTemp->handshakeSize);

        /*
         * Current fragment should have the same
         * length as first fragment received.
         */
        if (allocMsgLen != msgLen)
        {
            /* inconsistent handhshake message length */
            /* silently drop packet */
            goto exit;
        }

        buffer = pMsgBuffer->ptr + sizeof(DTLSHandshakeHeader);
    }
    nextHoleFirst = pMsgBuffer->firstHoleOffset;
    data = (ubyte*)pMsg + sizeof(DTLSHandshakeHeader);

    /* 1. get next hole descriptor ==> hole. if no more entries, goto step 8 */
    prevHoleFirst = holeFirst = holeLast = 65535;

STEP1:
    if (nextHoleFirst == 65535)
    {
        goto exit;
    }
    if (holeFirst != 65535 && holeLast != 65535)
    {
        prevHoleFirst = holeFirst;
    }
    holeFirst = nextHoleFirst;
    holeLast = getShortValue(buffer+holeFirst+2);

    /* make sure value is in valid range */
    if ((holeLast != 65535) && (holeLast > msgLen))
    {
        /* hole is smashed by fragment data ? */
        status = ERR_DTLS_DEFRAG_INVALID_HOLE_DESCRIPTOR;
        goto exit;
    }

    nextHoleFirst = getShortValue(buffer+holeFirst+4);

    /* make sure value is in valid range */
    if ((nextHoleFirst != 65535) && (nextHoleFirst > msgLen))
    {
        /* hole is smashed by fragment data ? */
        status = ERR_DTLS_DEFRAG_INVALID_HOLE_DESCRIPTOR;
        goto exit;
    }

    /* 2. if (fragment.first > hole.last) goto step 1 */
    if (fragFirst > holeLast)
        goto STEP1;

    /* 3. if (fragment.last < hole.first) goto step 1 (NOTE: thought we should return ) */
    if (fragLast < holeFirst)
        goto STEP8;

    /* 4. delete hole */
    if (pMsgBuffer->firstHoleOffset == holeFirst)
    {
        pMsgBuffer->firstHoleOffset = nextHoleFirst;
    }
    if (prevHoleFirst != 65535)
    {
        setShortValue(buffer+prevHoleFirst+4, nextHoleFirst);
    }

    /* 5. if (fragment.first > hole.first) newHole(hole.first, fragment.first-1) */
    if (fragFirst > holeFirst)
    {
        if (8 > ( (fragFirst-1) - holeFirst ))
        {
            /* hole size has to be at least 8 bytes */
            status = ERR_DTLS_DEFRAG_HOLE_SIZE_TOO_SMALL;
            goto exit;
        }

        /* setShortValue(buffer+holeFirst, holeFirst); */
        setShortValue(buffer+holeFirst+2, fragFirst-1);
        if (fragLast < holeLast)
        {
           setShortValue(buffer+holeFirst+4, fragLast+1);
        }
        if (pMsgBuffer->firstHoleOffset > holeFirst)
        {
            pMsgBuffer->firstHoleOffset = holeFirst;
        }
        if (prevHoleFirst != 65535)
        {
           setShortValue(buffer+prevHoleFirst+4, holeFirst);
        }
    }
    /* 6. if (fragment.last < hole.last) newHole(fragment.last, hole.last) */
    if (fragLast < holeLast)
    {
        if ((holeLast + 1 != msgLen) && (8 > ( holeLast - (fragLast+1) )))
        {
            /* hole size has to be at least 8 bytes
             * except for the last hole
             */
            status = ERR_DTLS_DEFRAG_HOLE_SIZE_TOO_SMALL;
            goto exit;
        }

        setShortValue(buffer+fragLast+1, fragLast+1);
        setShortValue(buffer+fragLast+1+2, holeLast);
        setShortValue(buffer+fragLast+1+4, nextHoleFirst);
        if (pMsgBuffer->firstHoleOffset > fragLast+1)
        {
            pMsgBuffer->firstHoleOffset = fragLast+1;
        }
        if (fragFirst <= holeFirst && prevHoleFirst != 65535)
        {
           setShortValue(buffer+prevHoleFirst+4, fragLast+1);
        }
    }

    /* 7. goto step 1 */
    start = (fragFirst >= holeFirst? fragFirst : holeFirst);
    end = (fragLast <= holeLast? fragLast : holeLast);
    DIGI_MEMCPY(buffer + start, data + (start - fragFirst), (end - start)+1);
    goto STEP1;

STEP8:

exit:
    if ((OK > status) && pMsgBuffer)
    {
        if (NULL != pMsgBuffer->ptr)
            FREE(pMsgBuffer->ptr);

        pMsgBuffer->ptr = NULL;
        pMsgBuffer->recordSize = 0;
    }

#if defined(__ENABLE_DIGICERT_TLS13__)
    if (OK == status && NULL != pMsgBuffer)
    {
        RecordListNode *pNode = NULL;

        status = DIGI_MALLOC((void **)&pNode, sizeof(*pNode));
        if (OK != status)
            return status;

        pNode->seqnumHigh = pSSLSock->peerSeqnumHigh;
        pNode->seqnum = pSSLSock->peerSeqnum;

        if (NULL != pMsgBuffer->pRecordNodeList)
        {
            pNode->pNext = pMsgBuffer->pRecordNodeList;
        }
        else
        {
            pNode->pNext = NULL;
        }
        pMsgBuffer->pRecordNodeList = pNode;

    }
#endif

    return status;
}

/*------------------------------------------------------------------*/

static ubyte4
calculateExtraFragmentHeader(SSLSocket *pSSLSock, ubyte4 numBufs)
{
    ubyte4 fragmentLen = 0;
    ubyte4 headerLen;
    ubyte4 maxDataLen;
    ubyte4 i;

    if (pSSLSock->sslMinorVersion == DTLS13_MINORVERSION)
    {
        headerLen = DTLS13_MOC_RECORD_HEADER_LEN + sizeof(DTLSHandshakeHeader);
    }
    else
    {
        headerLen = sizeof(DTLSRecordHeader) + sizeof(DTLSHandshakeHeader);
    }

    if (pSSLSock->dtlsPMTU <= headerLen)
    {
        return 0;
    }

    maxDataLen = pSSLSock->dtlsPMTU - headerLen;

    for (i = 0; i < numBufs; i++)
    {
        ubyte4 dataLen = pSSLSock->buffers[i].length - headerLen;
        ubyte4 temp;

        temp = dataLen / maxDataLen + ((dataLen % maxDataLen) != 0? 1 : 0);

        if (temp > 0)
        {
            temp -= 1;
        }
        fragmentLen += temp;
    }

    fragmentLen = fragmentLen * headerLen;

    return fragmentLen;
}

static MSTATUS
setSeqNum(DTLSRecordHeader *pSRH, ubyte4 seqNumHigh, ubyte4 seqNum)
{
    ubyte *pSeqNumMessage;

    pSeqNumMessage = (ubyte*) pSRH->epoch;

    pSeqNumMessage[0]  = (ubyte)(seqNumHigh >> 24);
    pSeqNumMessage[1]  = (ubyte)(seqNumHigh >> 16);
    pSeqNumMessage[2]  = (ubyte)(seqNumHigh >> 8);
    pSeqNumMessage[3]  = (ubyte)(seqNumHigh);
    pSeqNumMessage[4]  = (ubyte)(seqNum >> 24);
    pSeqNumMessage[5]  = (ubyte)(seqNum >> 16);
    pSeqNumMessage[6]  = (ubyte)(seqNum >> 8);
    pSeqNumMessage[7]  = (ubyte)(seqNum);

    return OK;
}

/*
 * Assumption: pSSLSock->pOutputBufferBase has preallocated space for fragmentation
 * PMTU is > sizeof(SSLRecordHeader)+sizeof(SSLHandshakeHeader)+8
*/
static MSTATUS
fragmentHandshakeMessages(SSLSocket *pSSLSock, ubyte4 fragmentLen)
{
    sbyte4 bufIdx;
    ubyte4 headerSize = sizeof(DTLSRecordHeader) + sizeof(DTLSHandshakeHeader);
    ubyte4 maxDataLen = pSSLSock->dtlsPMTU - headerSize;
    ubyte* dst = pSSLSock->pOutputBuffer + pSSLSock->outputBufferSize;
    ubyte* src = pSSLSock->pOutputBuffer + pSSLSock->outputBufferSize - fragmentLen;
    ubyte4 seqNumHigh;
    ubyte4 seqNum;
    ubyte4 seqNumAdj;
    ubyte4 i;

    if (fragmentLen == 0)
    {
        /* no need to fragment, return */
        return OK;
    }

    if (pSSLSock->dtlsPMTU < headerSize)
    {
        return ERR_DTLS_MTU_TOO_SMALL;
    }

    seqNumAdj = fragmentLen / headerSize;

    for (i = 0; i < seqNumAdj; i++)
    {
        /* No need to check if overflow occured as this only occurs during the handshake phase */
        if (0 == (++pSSLSock->ownSeqnum))
            pSSLSock->ownSeqnumHigh = (pSSLSock->ownSeqnumHigh & 0xffff0000) | ((pSSLSock->ownSeqnumHigh + 1) & 0xffff);
    }

    seqNumHigh = pSSLSock->ownSeqnumHigh;
    seqNum     = pSSLSock->ownSeqnum;

    for (bufIdx = pSSLSock->numBuffers-1; bufIdx >=0; bufIdx--)
    {
        ubyte4 dataLen = pSSLSock->buffers[bufIdx].length - headerSize;
        ubyte4 dataLeft = dataLen;
        DTLSRecordHeader *pSRH;

        if (dataLen <= maxDataLen)
        {
            /* no need to fragment this buffer */
            if (dst > src)
            {
                for (i = 0; i < dataLen + headerSize; i++)
                {
                    *(--dst) = *(--src);
                }
            }
            else
            {
                /* dst == src, skip fragment */
                dst -= (dataLen + headerSize);
                src -= (dataLen + headerSize);
            }

            /* Adjust the record sequence number */
            pSRH = (DTLSRecordHeader*)(dst);
            setSeqNum(pSRH, seqNumHigh, seqNum);

            if (0xffffffff == (--seqNum))
                seqNumHigh = (seqNumHigh & 0xffff0000) | ((seqNumHigh - 1) & 0xffff);
        } else
        {
            while (dataLeft > 0)
            {
                ubyte4 newDataLen  = dataLeft <= maxDataLen? dataLeft : maxDataLen;
                ubyte4 startOffset = dataLeft - newDataLen;
                DTLSRecordHeader    *pSRH;
                DTLSHandshakeHeader *pHSH;

                for (i = 0; i < newDataLen; i++)
                {
                    *(--dst) =  *(--src);
                }

                for (i = headerSize; i > 0; i--)
                {
                    *(--dst) = *(pSSLSock->buffers[bufIdx].pHeader + i - 1);
                }

                /* reset record header:  seq number and record length */
                pSRH = (DTLSRecordHeader*)(dst);
                setSeqNum(pSRH, seqNumHigh, seqNum);

                if (0xffffffff == (--seqNum))
                    seqNumHigh = (seqNumHigh & 0xffff0000) | ((seqNumHigh - 1) & 0xffff);

                setShortValue(pSRH->recordLength, newDataLen + sizeof(DTLSHandshakeHeader));

                /* reset handshake header: fragoffset and fragLength */
                pHSH = (DTLSHandshakeHeader*)(dst + sizeof(DTLSRecordHeader));
                setMediumValue(pHSH->fragOffset, startOffset);
                setMediumValue(pHSH->fragLength, newDataLen);
                dataLeft -= newDataLen;
            }
            src -= headerSize;
        }
    }

    /* The value of ownSeqnum should be the next usable sequence number, not
     * the last send sequence number. we need to increment here to prepare for
     * next message. 
     */
    if (0 == (++pSSLSock->ownSeqnum))
        pSSLSock->ownSeqnumHigh = (pSSLSock->ownSeqnumHigh & 0xffff0000) | ((pSSLSock->ownSeqnumHigh + 1) & 0xffff);
    return OK;
}

/*------------------------------------------------------------------*/

static MSTATUS
releaseRetransmissionBuffer(SSLSocket *pSSLSock)
{
    ubyte4 i;
#if defined(__ENABLE_DIGICERT_TLS13__)
    RecordListNodePtr pRecords;
#endif

    for (i = 0; i < MAX_HANDSHAKE_MESG_IN_FLIGHT; i++)
    {
        if (NULL != pSSLSock->retransBuffers[i].pData)
            FREE(pSSLSock->retransBuffers[i].pData);

        pSSLSock->retransBuffers[i].pData       = NULL;
        pSSLSock->retransBuffers[i].length      = 0;
        pSSLSock->retransBuffers[i].recordType  = 0;

#if defined(__ENABLE_DIGICERT_TLS13__)
        pSSLSock->retransBuffers[i].handshakeType = 0;
        while (pSSLSock->retransBuffers[i].pRecordNodeList)
        {
            pRecords = pSSLSock->retransBuffers[i].pRecordNodeList;
            pSSLSock->retransBuffers[i].pRecordNodeList = pSSLSock->retransBuffers[i].pRecordNodeList->pNext;
            pRecords->pNext = NULL;
            DIGI_FREE((void **) &pRecords);
        }
#endif
    }

#if defined(__ENABLE_DIGICERT_TLS13__)
    if (DTLS13_MINORVERSION < pSSLSock->sslMinorVersion)
    {
        pSSLSock->oldSeqnumHigh = pSSLSock->ownSeqnumHigh;
        pSSLSock->oldSeqnum     = pSSLSock->ownSeqnum;
    }
#endif

    /* reset the retransmission timer */
    pSSLSock->dtlsHandshakeTimeout = 1000;

    return OK;
}

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_TLS13__
static MSTATUS
releaseRetransmissionBufferType(SSLSocket *pSSLSock, ubyte4 type)
{
    ubyte4 i;
    RecordListNodePtr pRecords;

    for (i = 0; i < MAX_HANDSHAKE_MESG_IN_FLIGHT; i++)
    {
        if (NULL == pSSLSock->retransBuffers[i].pData)
            continue;

        if (pSSLSock->retransBuffers[i].handshakeType != type)
            continue;

        FREE(pSSLSock->retransBuffers[i].pData);

        pSSLSock->retransBuffers[i].pData       = NULL;
        pSSLSock->retransBuffers[i].length      = 0;
        pSSLSock->retransBuffers[i].recordType  = 0;

        pSSLSock->retransBuffers[i].handshakeType = 0;
        while (pSSLSock->retransBuffers[i].pRecordNodeList)
        {
            pRecords = pSSLSock->retransBuffers[i].pRecordNodeList;
            pSSLSock->retransBuffers[i].pRecordNodeList = pSSLSock->retransBuffers[i].pRecordNodeList->pNext;
            pRecords->pNext = NULL;
            DIGI_FREE((void **) &pRecords);
        }
    }

    /* reset the retransmission timer */
    pSSLSock->postHandshakeState[type].msgTimeout = 1000;
    return OK;
}

static MSTATUS
addDataToRetransmissionBufferDTLS13(SSLSocket *pSSLSock, ubyte recordType, const sbyte* data, sbyte4 dataSize, ubyte4 seqnumHigh, ubyte4 seqnum)
{
    MSTATUS status = ERR_DTLS_RETRANSMISSION_BUFFERS_FULL;
    ubyte4  i;

    for (i = 0; i < MAX_HANDSHAKE_MESG_IN_FLIGHT; i++)
    {
        if (NULL == pSSLSock->retransBuffers[i].pData)
        {
            /* record handshake messages for retransmission */
            pSSLSock->retransBuffers[i].pData = MALLOC(dataSize);

            if (NULL == pSSLSock->retransBuffers[i].pData)
            {
                status = ERR_MEM_ALLOC_FAIL;
                goto exit;
            }

            DIGI_MEMCPY(pSSLSock->retransBuffers[i].pData, data, dataSize);

            pSSLSock->retransBuffers[i].length     = dataSize;
            pSSLSock->retransBuffers[i].recordType = recordType;

            /* initiate with first record that this was sent under */
            status = DIGI_MALLOC((void **) &pSSLSock->retransBuffers[i].pRecordNodeList, sizeof(*pSSLSock->retransBuffers[i].pRecordNodeList));
            if (OK != status)
                goto exit;
            
            pSSLSock->retransBuffers[i].pRecordNodeList->seqnumHigh = seqnumHigh;
            pSSLSock->retransBuffers[i].pRecordNodeList->seqnum = seqnum;
            pSSLSock->retransBuffers[i].pRecordNodeList->pNext = NULL;

            pSSLSock->retransBuffers[i].epoch = seqnumHigh >> 16;

            if (kSslSecureSessionEstablished != SSL_OPEN_STATE(pSSLSock))
            {
                /* certificate authentication can happen on both ends */
                if (SSL_CERTIFICATE_REQUEST       == data[0] ||
                    SSL_CERTIFICATE               == data[0] ||
                    SSL_CLIENT_CERTIFICATE_VERIFY == data[0] ||
                    SSL_FINISHED                  == data[0] ||
                    SSL_ENCRYPTED_EXTENSIONS      == data[0])
                {
                    pSSLSock->retransBuffers[i].handshakeType = kMainHandshake;
                }
            }
            else
            {
                if (SSL_NEW_SESSION_TICKET == data[0])
                {
                    pSSLSock->retransBuffers[i].handshakeType = kNewSessionTicket;
                }
                else if (SSL_KEY_UPDATE == data[0])
                {
                    pSSLSock->retransBuffers[i].handshakeType = kKeyUpdate;
                }
                else if (SSL_CERTIFICATE_REQUEST       == data[0] ||
                         SSL_CERTIFICATE               == data[0] ||
                         SSL_CLIENT_CERTIFICATE_VERIFY == data[0] ||
                         SSL_FINISHED                  == data[0])
                {
                    pSSLSock->retransBuffers[i].handshakeType = kCertificateRequest;
                }
            }

            status = OK;
            break;
        }
    }

exit:
    return status;
}
#endif

static MSTATUS
addDataToRetransmissionBuffer(SSLSocket *pSSLSock, ubyte recordType, const sbyte* data, sbyte4 dataSize)
{
    MSTATUS status = ERR_DTLS_RETRANSMISSION_BUFFERS_FULL;
    ubyte4  i;

    for (i = 0; i < MAX_HANDSHAKE_MESG_IN_FLIGHT; i++)
    {
        if (NULL == pSSLSock->retransBuffers[i].pData)
        {
            /* record handshake messages for retransmission */
            pSSLSock->retransBuffers[i].pData = MALLOC(dataSize);

            if (NULL == pSSLSock->retransBuffers[i].pData)
            {
                status = ERR_MEM_ALLOC_FAIL;
                goto exit;
            }

            DIGI_MEMCPY(pSSLSock->retransBuffers[i].pData, data, dataSize);

            pSSLSock->retransBuffers[i].length     = dataSize;
            pSSLSock->retransBuffers[i].recordType = recordType;

            status = OK;
            break;
        }
    }

exit:
    return status;
}

#ifdef __ENABLE_DIGICERT_TLS13__
static MSTATUS processACK(SSLSocket* pSSLSock, ubyte *pMsgRemaining, enum postHandshakeType *pType)
{
    MSTATUS status = OK;
    ubyte *pMsg = (ubyte *) pSSLSock->pReceiveBuffer + pSSLSock->offset;
    ubyte4 msgLen = pSSLSock->recordSize;
    ubyte2 len;
    ubyte retransCount = MAX_HANDSHAKE_MESG_IN_FLIGHT;
    ubyte record[16];

    *pType = kNoAcknowledgedMessage;

    if (NULL == pMsg) /* jic */
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    if (pSSLSock->offset > msgLen || msgLen - pSSLSock->offset < 2)
    {
        status = ERR_INVALID_INPUT;
        goto exit;
    }

    len = getShortValue(pMsg);
    if (len != msgLen - pSSLSock->offset - 2 || len % 16 != 0)
    {
        status = ERR_INVALID_INPUT;
        goto exit;
    }
    pMsg += 2;

    while (len >= 16) /* size of a single record */
    {
        /* for each record, look for it in list */
        for (int i = 0; i < MAX_HANDSHAKE_MESG_IN_FLIGHT; i++)
        {
            intBoolean found = FALSE;
            if (NULL != pSSLSock->retransBuffers[i].pData &&
                NULL != pSSLSock->retransBuffers[i].pRecordNodeList)
            {
                RecordListNodePtr pNode = pSSLSock->retransBuffers[i].pRecordNodeList; 
                while(pNode)
                {
                    found = TRUE;
                    DIGI_MEMSET(record, 0x00, 16);
                    record[6] = (ubyte) ((pNode->seqnumHigh >> 24) & 0xff);
                    record[7] = (ubyte) ((pNode->seqnumHigh >> 16) & 0xff);

                    /* first 2 bytes of seq num leave zero */
                    /* next 6 are in seqnumHigh and seqnum */
                    record[10] = (ubyte) ((pNode->seqnumHigh >> 8) & 0xff);
                    record[11] = (ubyte) ((pNode->seqnumHigh) & 0xff);
                    record[12] = (ubyte) ((pNode->seqnum >> 24) & 0xff);
                    record[13] = (ubyte) ((pNode->seqnum >> 16) & 0xff);
                    record[14] = (ubyte) ((pNode->seqnum >> 8) & 0xff);
                    record[15] = (ubyte) ((pNode->seqnum) & 0xff);
                    for(int j = 0; j < 16; j++)
                    {
                        if(record[j] != pMsg[j])
                        {
                            found = FALSE;
                            break;
                        }
                    }
                    if (found) /* we found record, look no further */
                        break;
                    pNode = pNode->pNext;
                }

            }

            if (found)
            {
                /* no need to retransmit this message any longer
                 * it has been acknowledged by peer */
                RecordListNodePtr pNode;
                ubyte4 freeCount = 0;

                /* get type of the message being acknowledged */
                if (SSL_NEW_SESSION_TICKET == pSSLSock->retransBuffers[i].pData[0])
                {
                    *pType = kNewSessionTicket;
                }
                else if (SSL_FINISHED == pSSLSock->retransBuffers[i].pData[0])
                {
                    if (kSslSecureSessionEstablished != SSL_OPEN_STATE(pSSLSock))
                    {
                        *pType = kMainHandshake;
                    }
                    else
                    {
                        *pType = kCertificateRequest;
                    }
                }
                else if (SSL_KEY_UPDATE == pSSLSock->retransBuffers[i].pData[0])
                {
                    *pType = kKeyUpdate;
                    pSSLSock->keyUpdateMessageSent = FALSE;
                }

                while(pSSLSock->retransBuffers[i].pRecordNodeList)
                {
                    pNode = pSSLSock->retransBuffers[i].pRecordNodeList;
                    pSSLSock->retransBuffers[i].pRecordNodeList = pSSLSock->retransBuffers[i].pRecordNodeList->pNext;
                    pNode->pNext = NULL;
                    DIGI_FREE((void**)&pNode);
                }

                /* remove from retransmission buffer */
                FREE(pSSLSock->retransBuffers[i].pData);
                pSSLSock->retransBuffers[i].pData = NULL;
                pSSLSock->retransBuffers[i].length = 0;
                pSSLSock->retransBuffers[i].recordType = 0;
                break;
            }
        }
        pMsg += 16;
        len -= 16;
    }

    for (int i = 0; i < MAX_HANDSHAKE_MESG_IN_FLIGHT; i++)
        if (NULL == pSSLSock->retransBuffers[i].pData)
        {
            retransCount--;
        }

    if (NULL != pMsgRemaining)
    {
        *pMsgRemaining = retransCount;
    }
exit:
    return status;
}

/*------------------------------------------------------------------*/
static MSTATUS acknowledgeCurrentRecord(SSLSocket *pSSLSock)
{
    MSTATUS status;
    RecordListNode pNode;

    pNode.pNext = NULL;
    pNode.seqnumHigh = pSSLSock->peerSeqnumHigh;
    pNode.seqnum = pSSLSock->peerSeqnum;

    status = sendACK(pSSLSock, &pNode, 1);

    return status;
}

static MSTATUS addReceivedRecordNode(SSLSocket *pSSLSock, enum postHandshakeType type)
{
    MSTATUS status = OK;
    RecordListNode *pNode = NULL;

    status = DIGI_MALLOC((void **) &pNode, sizeof(RecordListNode));
    if (OK != status)
        return status;

    pNode->seqnumHigh = pSSLSock->peerSeqnumHigh;
    pNode->seqnum     = pSSLSock->peerSeqnum;

    if (pSSLSock->postHandshakeState[type].pRecvRecords)
    {
        pNode->pNext = pSSLSock->postHandshakeState[type].pRecvRecords;
        pSSLSock->postHandshakeState[type].recvRecordsLen++;
    }
    else
    {
        pNode->pNext = NULL;
        pSSLSock->postHandshakeState[type].recvRecordsLen = 1;
    }
    pSSLSock->postHandshakeState[type].pRecvRecords = pNode; pNode = NULL;
    
    /* no exit block needed */
    return status;
}

/*------------------------------------------------------------------*/

static MSTATUS addReceivedRecord(SSLSocket* pSSLSock)
{
    MSTATUS status              = OK;
    RecordListNode *pTmp        = NULL;
    msgBufferDescr *pMsgBuffer  = &pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq-pSSLSock->msgBase];
    
    if (NULL == pMsgBuffer->ptr)
    {
        return ERR_NULL_POINTER;
    }

    /* move all nodes from the msgBufferDescr to the pRecvRecords */
    pTmp = pMsgBuffer->pRecordNodeList;
    while (pTmp)
    {
        /* remove pTmp from pRecordNodeList */
        pMsgBuffer->pRecordNodeList = pMsgBuffer->pRecordNodeList->pNext;
        pTmp->pNext = NULL;

        /* add pTmp to pRecvRecords */
        if (pSSLSock->pRecvRecords)
        {
            pTmp->pNext = pSSLSock->pRecvRecords;
        }
        pSSLSock->pRecvRecords = pTmp;
        pSSLSock->recvRecordsLen++;
        pTmp = pMsgBuffer->pRecordNodeList;
    }

    /* no cleanup since we don't error after allocation */ 
    return status;
}

/*------------------------------------------------------------------*/

static void freeReceivedRecords(SSLSocket *pSSLSock)
{
    RecordListNode *pNode = pSSLSock->pRecvRecords;
    RecordListNode *pNext = NULL;
    
    while(NULL != pNode)
    {
        pNext = pNode->pNext;
        (void) DIGI_MEMSET_FREE((ubyte **) &pNode, sizeof(RecordListNode));
        pNode = pNext;
    }
    
    pSSLSock->pRecvRecords = NULL;
    pSSLSock->recvRecordsLen = 0;
}

/*------------------------------------------------------------------*/

static MSTATUS freeStateRecvRecords(PostHandshakeState *pState)
{
    MSTATUS status;
    RecordListNodePtr pRecords;

    if (NULL == pState)
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    while (pState->pRecvRecords)
    {
        pRecords = pState->pRecvRecords;
        pState->pRecvRecords = pState->pRecvRecords->pNext;
        pRecords->pNext = NULL;
        DIGI_FREE((void**)&pRecords);
        pState->recvRecordsLen--;
    }
    status = OK;

exit:
    return status;
}

/*------------------------------------------------------------------*/

static MSTATUS sendACK(SSLSocket* pSSLSock, RecordListNodePtr pRecords, ubyte4 recordsLen)
{
    MSTATUS             status = OK;
    ubyte*              pAckMessage = NULL;
    ubyte*              pPtr = NULL;
    ubyte4              ackMsgSize = 16*(recordsLen); /* 16 bytes per record */
    RecordListNode*     pNode = NULL;
    
    if (ackMsgSize > 0xffff)
    {
        status = ERR_INVALID_INPUT;
        goto exit;
    }

    status = DIGI_CALLOC((void **) &pAckMessage, 1, ackMsgSize + 2); /* add 2 bytes for the total len */
    if (OK != status)
        goto exit;

    pPtr = pAckMessage;
    setShortValue(pPtr, (ubyte2) ackMsgSize);
    pPtr += 2;
    
    pNode = pRecords;
    while (NULL != pNode)
    {
        /* first 6 bytes of epoch leave zero */
        /* Next 2 bytes are the high bytes of seqnumHigh */
        pPtr[6] = (ubyte) ((pNode->seqnumHigh >> 24) & 0xff);
        pPtr[7] = (ubyte) ((pNode->seqnumHigh >> 16) & 0xff);
        
        /* first 2 bytes of seq num leave zero */
        /* next 6 are in seqnumHigh and seqnum */
        pPtr[10] = (ubyte) ((pNode->seqnumHigh >> 8) & 0xff);
        pPtr[11] = (ubyte) ((pNode->seqnumHigh) & 0xff);
        pPtr[12] = (ubyte) ((pNode->seqnum >> 24) & 0xff);
        pPtr[13] = (ubyte) ((pNode->seqnum >> 16) & 0xff);
        pPtr[14] = (ubyte) ((pNode->seqnum >> 8) & 0xff);
        pPtr[15] = (ubyte) ((pNode->seqnum) & 0xff);

        pPtr += 16;
        pNode = pNode->pNext;
    }

    status = sendDataDTLS13(pSSLSock, SSL_ACK, (sbyte*)pAckMessage, ackMsgSize + 2, FALSE);

exit:

    if (NULL != pAckMessage)
    {
        MSTATUS cleanupStatus = DIGI_MEMSET_FREE(&pAckMessage, ackMsgSize + 2);
        if (OK <= status)
            status = cleanupStatus;
    }

    return (OK > status) ? status : OK;
}

/*------------------------------------------------------------------*/

static MSTATUS
sendDataDTLS13(SSLSocket* pSSLSock, ubyte protocol, const sbyte* data, sbyte4 dataSize, intBoolean skipEmptyMesg)
{
    ubyte*           pFreeBuffer = NULL;
    ubyte*           pSendBuffer;
    sbyte4           chunkLen;
    sbyte4           padLenMessage;
    ubyte4           sendBufferLen = 0;
    ubyte*           pRecordHeaderMessage;
    ubyte4           cipherRecordSize = DTLS13_MOC_RECORD_HEADER_LEN;
    const CipherSuiteInfo* pCS = pSSLSock->pActiveOwnCipherSuite;
    ubyte4           numBytesSent = 0;
    ubyte*           pSeqNumMessage;
    MSTATUS          status = OK;
    ubyte4           explicitIVLen = 0;
    ubyte4           fragAdjSize = 0;
    DTLSHandshakeHeader *pHSHTemp;
    sbyte4           maxRecordSize;
    ubyte4           fragOffset = 0;
    ubyte4           hashOrTagLen;
    ubyte4           minRecordLen;
    ubyte4           recordPadding;

    if (protocol == SSL_CHANGE_CIPHER_SPEC)
    {
        status = ERR_NULL_POINTER; /* TODO: invalid message type error */
        goto exit;
    }

    if (protocol == SSL_HANDSHAKE)
    {
        fragAdjSize = sizeof(DTLSHandshakeHeader);

        DIGI_MEMCPY(pSSLSock->HSHBytes, data, fragAdjSize);

        data += fragAdjSize;
        dataSize -= fragAdjSize;
    }

    hashOrTagLen = pCS->pCipherAlgo->getFieldFunc(TagLen) == 0? pCS->pCipherAlgo->getFieldFunc(Hash_Size) : pCS->pCipherAlgo->getFieldFunc(TagLen);

    /* compute the maximum data that can be sent in one record */
    maxRecordSize = pSSLSock->dtlsPMTU < SSL_RECORDSIZE? pSSLSock->dtlsPMTU : SSL_RECORDSIZE;
    minRecordLen = cipherRecordSize + hashOrTagLen + pCS->pCipherAlgo->getFieldFunc(Block_Size) + 1/*ContentType*/;

    if (maxRecordSize < (sbyte4) minRecordLen ||
        maxRecordSize < (sbyte4)(cipherRecordSize + AES_BLOCK_SIZE))
    {
        /* MTU is below minimum record size */
        status = ERR_DTLS_MTU_TOO_SMALL;
        goto exit;
    }

    chunkLen = maxRecordSize - (sbyte4) minRecordLen;

    /*
     * A chunk must fit the handshake header, and leave room for
     * payload whenever data remains.
     */
    if ((chunkLen < (sbyte4) fragAdjSize) ||
        (chunkLen == (sbyte4) fragAdjSize && 0 < dataSize))
    {
        status = ERR_DTLS_MTU_TOO_SMALL;
        goto exit;
    }

    if (chunkLen > dataSize + (sbyte4) fragAdjSize )
    {
        /* no reason to allocate more than required */
        chunkLen = dataSize + (sbyte4) fragAdjSize;
    }

    /* enough space for everything */
    if (OK > (status = CRYPTO_ALLOC(pSSLSock->hwAccelCookie, SSL_MALLOC_BLOCK_SIZE + chunkLen + hashOrTagLen + SSL_MALLOC_BLOCK_SIZE + AES_BLOCK_SIZE, TRUE, (void **)&pFreeBuffer)))
        goto exit;

    /* these fields never change */
    /* before computing MAC, format is seqnum + SRH + data + mac + padding
     * after MAC and before encryption, format is SRH + explicitIV + data + mac + padding
     * before pSRH points to explicitIVLen to the right of where it points to after encryption
     *
     * For DTLS, before computing MAC, format is SRH + data + mac + padding
     * after MAC and before encryption, format is SRH + explicitIV + data + mac + padding
     * notice that epoch+seqNo (8 bytes) are part of the SRH.
     */
    pRecordHeaderMessage = (ubyte*)((pFreeBuffer + SSL_MALLOC_BLOCK_SIZE + explicitIVLen) - cipherRecordSize);

    /* see notes above, the final resting place of pSRH is explicitIVLen left than what it starts with */
    pSendBuffer = pRecordHeaderMessage;

    /* compute pad length for encrypted message */
    padLenMessage = computePadLength(chunkLen + pCS->pCipherAlgo->getFieldFunc(Hash_Size), pCS->pCipherAlgo->getFieldFunc(Block_Size));

    while ((status >= OK) && (dataSize + fragAdjSize > 0))
    {
        if (dataSize < chunkLen - (sbyte4) fragAdjSize)
        {
            chunkLen = dataSize + (sbyte4) fragAdjSize;

            /* compute pad length for encrypted message */
            padLenMessage = computePadLength(chunkLen + pCS->pCipherAlgo->getFieldFunc(Hash_Size), pCS->pCipherAlgo->getFieldFunc(Block_Size));
        }

        recordPadding = 0;
        if ((ubyte4)chunkLen + 1 + hashOrTagLen + padLenMessage < AES_BLOCK_SIZE)
            recordPadding = AES_BLOCK_SIZE - (chunkLen + 1 + hashOrTagLen + padLenMessage);
        sendBufferLen = (ubyte4)(cipherRecordSize + chunkLen + hashOrTagLen + padLenMessage + 1 + recordPadding);

        /* already assigned
         pSeqNumMessage[8]  = (ubyte)(protocol); */

        if (protocol == SSL_HANDSHAKE)
        {
            /* copy DTLSHandshake header, and update fragment_offset + fragment_length accordingly */
            if (OK > (status = DIGI_MEMCPY(pRecordHeaderMessage + cipherRecordSize, pSSLSock->HSHBytes, sizeof(DTLSHandshakeHeader))))
                goto exit;
            pHSHTemp = (DTLSHandshakeHeader*)(pRecordHeaderMessage + cipherRecordSize);

            if (!pSSLSock->isRetransmit)
            {
                /* only overwrite fragment offset and length if this is not a retransmission message */
                setMediumValue(pHSHTemp->fragOffset, fragOffset);
                setMediumValue(pHSHTemp->fragLength, chunkLen - fragAdjSize);
            }
        }

        /* duplicate message data */
        if (OK > (status = DIGI_MEMCPY(pRecordHeaderMessage + cipherRecordSize + fragAdjSize, data, chunkLen - fragAdjSize)))
            goto exit;

        /* write header information here please */
        pRecordHeaderMessage[0] = 0x2C | ((ubyte) (0x03 & (pSSLSock->ownSeqnumHigh >> 16))); /* update lower two bits based on epoch value. */
        pRecordHeaderMessage[1] = 0xFF&(pSSLSock->ownSeqnum >> 8);
        pRecordHeaderMessage[2] = 0xFF&(pSSLSock->ownSeqnum);
        
        if (protocol == SSL_HANDSHAKE && !pSSLSock->isRetransmit)
        {
            if (OK > (status = addDataToRetransmissionBufferDTLS13(pSSLSock, protocol, (const sbyte *) pRecordHeaderMessage + cipherRecordSize, chunkLen, pSSLSock->ownSeqnumHigh, pSSLSock->ownSeqnum)))
                goto exit;
        }

        if (0 == (++pSSLSock->ownSeqnum))
            pSSLSock->ownSeqnumHigh = (pSSLSock->ownSeqnumHigh & 0xffff0000) | ((pSSLSock->ownSeqnumHigh + 1) & 0xffff);

        /* set the length to chunkLen prior to mac calc */
        pRecordHeaderMessage[cipherRecordSize + chunkLen] = (ubyte) protocol;
        if (recordPadding && OK > (status = DIGI_MEMSET(pRecordHeaderMessage + cipherRecordSize + chunkLen + 1, 0, recordPadding)))
            goto exit;
        setShortValue(pRecordHeaderMessage + 3, (ubyte2)(chunkLen + hashOrTagLen + padLenMessage + 1 + recordPadding));

        /* create real message record */
        if (OK > (status = pCS->pCipherAlgo->encryptRecordFunc(pSSLSock, ((ubyte *)(pRecordHeaderMessage + cipherRecordSize)), (ubyte2)(chunkLen + 1 + recordPadding), (sbyte)padLenMessage)))
            goto exit;

        if(OK > (status = maskRecordNumber(pSSLSock, pRecordHeaderMessage + 1, 2, pRecordHeaderMessage + cipherRecordSize, 1)))
            goto exit;

        data += (chunkLen - fragAdjSize);
        dataSize -= (chunkLen - fragAdjSize);

        if (protocol == SSL_HANDSHAKE && 0 == fragOffset)
        {
            numBytesSent += chunkLen;
        } else
        {
            numBytesSent += (chunkLen - fragAdjSize);
        }

        if (protocol == SSL_HANDSHAKE)
        {
            fragOffset += (chunkLen - fragAdjSize);
        }

        /* send real message record */
        if (SSL_FLAG_ENABLE_SEND_BUFFER & pSSLSock->runtimeFlags)
        {
            if ((NULL == pSSLSock->pOutputBufferBase) && (0 == dataSize))
            {
                pSSLSock->pOutputBufferBase = pFreeBuffer;
                pSSLSock->pOutputBuffer     = pSendBuffer;
                pSSLSock->outputBufferSize  = SSL_MALLOC_BLOCK_SIZE + chunkLen + hashOrTagLen + SSL_MALLOC_BLOCK_SIZE + AES_BLOCK_SIZE;
                pSSLSock->numBytesToSend    = sendBufferLen;

                pFreeBuffer                 = NULL;

                /* Sequence number overflowed. Perform renegotiation. */
                if (0 == pSSLSock->ownSeqnum && (0 == (pSSLSock->ownSeqnumHigh & 0xffff)))
                {
                    DEBUG_PRINTNL(DEBUG_SSL_MESSAGES, (sbyte*)"sendDataDTLS13() Sequence number overflow");
#if defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__)
                    status = SSLSOCK_initiateRehandshake(pSSLSock);
                    if (OK > status)
                    {
                        DEBUG_PRINTNL(DEBUG_SSL_MESSAGES, (sbyte*)"SSLSOCK_initiateRehandshake() failed");
                        goto exit;
                    }
#else
                    status = pSSLSock->server ? ERR_SSL_SERVER_RENEGOTIATE_NOT_ALLOWED : ERR_SSL_CLIENT_RENEGOTIATE_NOT_ALLOWED;
                    goto exit;
#endif
                }
                goto exit;
            }
            else
            {
                if (NULL == pSSLSock->pOutputBufferBase)
                {
                    pSSLSock->outputBufferSize = 0;
                    pSSLSock->pOutputBuffer = NULL;
                    pSSLSock->numBytesToSend = 0;
                }

                if (pSSLSock->outputBufferSize <
                             pSSLSock->numBytesToSend + sendBufferLen)
                {
                    /* Need to Realloc this buffer */
                    ubyte * output = MALLOC(pSSLSock->numBytesToSend + sendBufferLen);

                    if (NULL == output)
                    {
                        status = ERR_MEM_ALLOC_FAIL;
                        goto exit;
                    }

                    DIGI_MEMCPY(output, pSSLSock->pOutputBuffer, pSSLSock->numBytesToSend);
                    pSSLSock->outputBufferSize  = pSSLSock->numBytesToSend + sendBufferLen;

                    if (NULL != pSSLSock->pOutputBufferBase)
                        FREE(pSSLSock->pOutputBufferBase);

                    pSSLSock->pOutputBufferBase = output;
                }
                else
                {
                    if (pSSLSock->pOutputBufferBase != pSSLSock->pOutputBuffer)
                        DIGI_MEMMOVE(pSSLSock->pOutputBufferBase, pSSLSock->pOutputBuffer, pSSLSock->numBytesToSend);
                }

                pSSLSock->pOutputBuffer      = pSSLSock->pOutputBufferBase + pSSLSock->numBytesToSend;
                DIGI_MEMCPY(pSSLSock->pOutputBuffer, pSendBuffer, sendBufferLen);
                pSSLSock->pOutputBuffer      = pSSLSock->pOutputBufferBase;
                pSSLSock->numBytesToSend    += sendBufferLen;

                /* Sequence number overflowed. Perform renegotiation */
                if (0 == pSSLSock->ownSeqnum && (0 == (pSSLSock->ownSeqnumHigh & 0xffff)))
                {
                    DEBUG_PRINTNL(DEBUG_SSL_MESSAGES, (sbyte*)"sendDataDTLS13() Sequence number overflow");
#if defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__)
                    status = SSLSOCK_initiateRehandshake(pSSLSock);
                    if (OK > status)
                    {
                        DEBUG_PRINTNL(DEBUG_SSL_MESSAGES, (sbyte*)"SSLSOCK_initiateRehandshake() failed");
                        goto exit;
                    }
#else
                    status = pSSLSock->server ? ERR_SSL_SERVER_RENEGOTIATE_NOT_ALLOWED : ERR_SSL_CLIENT_RENEGOTIATE_NOT_ALLOWED;
                    goto exit;
#endif
                }
                if (0 == dataSize)
                    goto exit;
            }
        }
        else
        {
            /* !!! SSL_FLAG_ENABLE_SEND_BUFFER should be set */
            goto exit;
        }
    }

exit:
    CRYPTO_FREE(pSSLSock->hwAccelCookie, TRUE, (void **)&pFreeBuffer);

    /* if successful, return the total number of input bytes sent */
    if (OK == status)
        status = (MSTATUS)numBytesSent;

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
    if (OK > status)
        DEBUG_ERROR(DEBUG_SSL_TRANSPORT, (sbyte*)"sendData() returns status = ", status);
#endif

    return status;
}
#endif

/*------------------------------------------------------------------*/

static MSTATUS
sendDataDTLS(SSLSocket* pSSLSock, ubyte protocol, const sbyte* data, sbyte4 dataSize, intBoolean skipEmptyMesg)
{
    ubyte*           pFreeBuffer = NULL;
    ubyte*           pSendBuffer;
    sbyte4           chunkLen;
    sbyte4           padLenMessage;
    ubyte4           sendBufferLen = 0;
    DTLSRecordHeader* pRecordHeaderMessage;
    const CipherSuiteInfo* pCS = pSSLSock->pActiveOwnCipherSuite;
    ubyte4           numBytesSent = 0;
    ubyte4           seqNumHigh;
    ubyte4           seqNum;
    ubyte*           pSeqNumMessage;
    MSTATUS          status = OK;
    ubyte4           explicitIVLen;
    ubyte4           fragAdjSize = 0;
    DTLSHandshakeHeader *pHSHTemp;
    sbyte4           maxRecordSize;
    ubyte4           fragOffset = 0;
    ubyte4           hashOrTagLen;
    ubyte4           minRecordLen;

#if (defined(__ENABLE_DIGICERT_DTLS_SERVER__) || defined(__ENABLE_DIGICERT_DTLS_CLIENT__)) && defined(__ENABLE_DIGICERT_DTLS_SRTP__)
    if ((protocol == SSL_APPLICATION_DATA) && pSSLSock->isDTLS && pSSLSock->useSrtp &&
        (DTLS_FLAG_ENABLE_SRTP_DATA_SEND & pSSLSock->runtimeFlags))
    {
        status = ERR_DTLS_SRTP_CALLBACK_MISSING;
        if ((NULL != DTLS_dtlsSettings()->funcPtrSrtpEncodeCallback))
        {
            ubyte* encodedData;
            ubyte4 encodedDataSize;

            if (OK > (status = DTLS_dtlsSettings()->funcPtrSrtpEncodeCallback(SSL_findConnectionInstance(pSSLSock), &pSSLSock->peerDescr, data, dataSize,
                                                                                &encodedData, &encodedDataSize)))
            {
                goto exit;
            }
/* return sendbuffer */
            /* pSSLSock->pOutputBufferBase, pSSLSock->pOutputBufferRetran,
             * and pSSLSock->numBytesToSendRetran retains their values
             * for retransmissions of handshake messages and for eventual cleanup
             */
            pSSLSock->pOutputBuffer     = encodedData;
            pSSLSock->outputBufferSize  = encodedDataSize;
            pSSLSock->numBytesToSend    = encodedDataSize;

            status = pSSLSock->numBytesToSend;
        }
        return status;
    }
#endif

    if ((protocol == SSL_HANDSHAKE) || (protocol == SSL_CHANGE_CIPHER_SPEC))
    {
        if (!pSSLSock->isRetransmit)
        {
            if (OK > (status = addDataToRetransmissionBuffer(pSSLSock, protocol, data, dataSize)))
                goto exit;
        }

        if (protocol == SSL_HANDSHAKE)
        {
            fragAdjSize = sizeof(DTLSHandshakeHeader);

            if (0 == fragOffset)
            {
                /* save DTLS handshake header */
                DIGI_MEMCPY(pSSLSock->HSHBytes, data, fragAdjSize);

                data += fragAdjSize;
                dataSize -= fragAdjSize;
            }
        }
    }
    explicitIVLen = EXPLICIT_IV_SIZE(pSSLSock->sslMinorVersion, pCS);
    hashOrTagLen = pCS->pCipherAlgo->getFieldFunc(TagLen) == 0? pCS->pCipherAlgo->getFieldFunc(Hash_Size) : pCS->pCipherAlgo->getFieldFunc(TagLen);

    /* compute the maximum data that can be sent in one record */
    maxRecordSize = pSSLSock->dtlsPMTU < SSL_RECORDSIZE? pSSLSock->dtlsPMTU : SSL_RECORDSIZE;
    minRecordLen = sizeof(DTLSRecordHeader) + hashOrTagLen + pCS->pCipherAlgo->getFieldFunc(Block_Size) + explicitIVLen;

    if (maxRecordSize < (sbyte4) minRecordLen)
    {
        /* MTU is below minimum record size */
        status = ERR_DTLS_MTU_TOO_SMALL;
        goto exit;
    }

    chunkLen = maxRecordSize - (sbyte4) minRecordLen;

    /*
     * A chunk must fit the handshake header, and leave room for
     * payload whenever data remains.
     */
    if ((chunkLen < (sbyte4) fragAdjSize) ||
        (chunkLen == (sbyte4) fragAdjSize && 0 < dataSize))
    {
        status = ERR_DTLS_MTU_TOO_SMALL;
        goto exit;
    }

    if (chunkLen > dataSize + (sbyte4) fragAdjSize )
    {
        /* no reason to allocate more than required */
        chunkLen = dataSize + (sbyte4) fragAdjSize;
    }

    /* enough space for everything */
    if (OK > (status = CRYPTO_ALLOC(pSSLSock->hwAccelCookie, SSL_MALLOC_BLOCK_SIZE + explicitIVLen + chunkLen + SSL_MAXDIGESTSIZE + SSL_MAXIVSIZE + SSL_MALLOC_BLOCK_SIZE, TRUE, (void **)&pFreeBuffer)))
        goto exit;

    /* these fields never change */
    /* before computing MAC, format is seqnum + SRH + data + mac + padding
     * after MAC and before encryption, format is SRH + explicitIV + data + mac + padding
     * before pSRH points to explicitIVLen to the right of where it points to after encryption
     *
     * For DTLS, before computing MAC, format is SRH + data + mac + padding
     * after MAC and before encryption, format is SRH + explicitIV + data + mac + padding
     * notice that epoch+seqNo (8 bytes) are part of the SRH.
     */
    pRecordHeaderMessage = (DTLSRecordHeader *)((pFreeBuffer + SSL_MALLOC_BLOCK_SIZE + explicitIVLen) - sizeof(DTLSRecordHeader));

    pSeqNumMessage = (ubyte *)(pRecordHeaderMessage->epoch);
    pRecordHeaderMessage->majorVersion = DTLS1_MAJORVERSION;
    pRecordHeaderMessage->protocol     = protocol;
    pRecordHeaderMessage->minorVersion = pSSLSock->sslMinorVersion;

    /* see notes above, the final resting place of pSRH is explicitIVLen left than what it starts with */
    pSendBuffer = (ubyte *)pRecordHeaderMessage;

    /* compute pad length for encrypted message */
    padLenMessage = computePadLength(chunkLen + pCS->pCipherAlgo->getFieldFunc(Hash_Size), pCS->pCipherAlgo->getFieldFunc(Block_Size));

    /* set the length of the first n chunk records */
    sendBufferLen += (ubyte4)(sizeof(DTLSRecordHeader) + explicitIVLen + chunkLen + hashOrTagLen + padLenMessage);

    while ((status >= OK) && (dataSize + (sbyte4) fragAdjSize > 0))
    {
        if (dataSize < chunkLen - (sbyte4) fragAdjSize)
        {
            sendBufferLen = 0;

            chunkLen = dataSize + (sbyte4) fragAdjSize;

            /* compute pad length for encrypted message */
            padLenMessage = computePadLength(chunkLen + pCS->pCipherAlgo->getFieldFunc(Hash_Size), pCS->pCipherAlgo->getFieldFunc(Block_Size));

            sendBufferLen += (ubyte4)(sizeof(DTLSRecordHeader) + explicitIVLen + chunkLen + hashOrTagLen + padLenMessage);
        }

        seqNumHigh = pSSLSock->ownSeqnumHigh;
        seqNum     = pSSLSock->ownSeqnum;

        pSeqNumMessage[0]  = (ubyte)(seqNumHigh >> 24);
        pSeqNumMessage[1]  = (ubyte)(seqNumHigh >> 16);
        pSeqNumMessage[2]  = (ubyte)(seqNumHigh >> 8);
        pSeqNumMessage[3]  = (ubyte)(seqNumHigh);
        pSeqNumMessage[4]  = (ubyte)(seqNum >> 24);
        pSeqNumMessage[5]  = (ubyte)(seqNum >> 16);
        pSeqNumMessage[6]  = (ubyte)(seqNum >> 8);
        pSeqNumMessage[7]  = (ubyte)(seqNum);

        /* already assigned
         pSeqNumMessage[8]  = (ubyte)(protocol); */

        if (0 == (++pSSLSock->ownSeqnum))
            pSSLSock->ownSeqnumHigh = (pSSLSock->ownSeqnumHigh & 0xffff0000) | ((pSSLSock->ownSeqnumHigh + 1) & 0xffff);

        if (protocol == SSL_HANDSHAKE)
        {
            if (OK > (status = DIGI_MEMCPY(((ubyte *)(pRecordHeaderMessage + 1)) + explicitIVLen, pSSLSock->HSHBytes, sizeof(DTLSHandshakeHeader))))
                goto exit;
            pHSHTemp = (DTLSHandshakeHeader*)((ubyte *)(pRecordHeaderMessage + 1) + explicitIVLen);
            setMediumValue(pHSHTemp->fragOffset, fragOffset);
            setMediumValue(pHSHTemp->fragLength, chunkLen - fragAdjSize);
        }

        /* duplicate message data */
        if (OK > (status = DIGI_MEMCPY(((ubyte *)(pRecordHeaderMessage + 1) + explicitIVLen + fragAdjSize), data, chunkLen - fragAdjSize)))
            goto exit;

        /* set the length to chunkLen prior to mac calc */
        setShortValue(pRecordHeaderMessage->recordLength, (ubyte2)chunkLen);

        /* create real message record */
        if (OK > (status = pCS->pCipherAlgo->encryptRecordFunc(pSSLSock, ((ubyte *)(pRecordHeaderMessage + 1)) + explicitIVLen, (ubyte2)chunkLen, (sbyte)padLenMessage)))
            goto exit;

        setShortValue(pRecordHeaderMessage->recordLength, (ubyte2)(explicitIVLen + chunkLen + hashOrTagLen + padLenMessage));

        data += (chunkLen - fragAdjSize);
        dataSize -= (chunkLen - fragAdjSize);

        if (protocol == SSL_HANDSHAKE && 0 == fragOffset)
        {
            numBytesSent += chunkLen;
        } else
        {
            numBytesSent += (chunkLen - fragAdjSize);
        }
        if (protocol == SSL_HANDSHAKE)
        {
            fragOffset += (chunkLen - fragAdjSize);
        }

        /* send real message record */
        if (SSL_FLAG_ENABLE_SEND_BUFFER & pSSLSock->runtimeFlags)
        {
            if ((NULL == pSSLSock->pOutputBufferBase) && (0 == dataSize))
            {
                pSSLSock->pOutputBufferBase = pFreeBuffer;
                pSSLSock->pOutputBuffer     = pSendBuffer;
                pSSLSock->outputBufferSize  = SSL_MALLOC_BLOCK_SIZE + explicitIVLen + chunkLen + SSL_MAXDIGESTSIZE + SSL_MAXIVSIZE;
                pSSLSock->numBytesToSend    = sendBufferLen;

                pFreeBuffer                 = NULL;

                /* Sequence number overflowed. Perform renegotiation. */
                if (0 == pSSLSock->ownSeqnum && (0 == (pSSLSock->ownSeqnumHigh & 0xffff)))
                {
                    DEBUG_PRINTNL(DEBUG_SSL_MESSAGES, (sbyte*)"sendDataDTLS() Sequence number overflow");
#if defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__)
                    status = SSLSOCK_initiateRehandshake(pSSLSock);
                    if (OK > status)
                    {
                        DEBUG_PRINTNL(DEBUG_SSL_MESSAGES, (sbyte*)"SSLSOCK_initiateRehandshake() failed");
                        goto exit;
                    }
#else
                    status = pSSLSock->server ? ERR_SSL_SERVER_RENEGOTIATE_NOT_ALLOWED : ERR_SSL_CLIENT_RENEGOTIATE_NOT_ALLOWED;
                    goto exit;
#endif
                }
                goto exit;
            }
            else
            {
                if (NULL == pSSLSock->pOutputBufferBase)
                {
                    pSSLSock->outputBufferSize = 0;
                    pSSLSock->pOutputBuffer = NULL;
                    pSSLSock->numBytesToSend = 0;
                }

                if (pSSLSock->outputBufferSize <
                             pSSLSock->numBytesToSend + sendBufferLen)
                {
                    /* Need to Realloc this buffer */
                    ubyte * output = MALLOC(pSSLSock->numBytesToSend + sendBufferLen);

                    if (NULL == output)
                    {
                        status = ERR_MEM_ALLOC_FAIL;
                        goto exit;
                    }

                    DIGI_MEMCPY(output, pSSLSock->pOutputBuffer, pSSLSock->numBytesToSend);
                    pSSLSock->outputBufferSize  = pSSLSock->numBytesToSend + sendBufferLen;

                    if (NULL != pSSLSock->pOutputBufferBase)
                        FREE(pSSLSock->pOutputBufferBase);

                    pSSLSock->pOutputBufferBase = output;
                }
                else
                {
                    if (pSSLSock->pOutputBufferBase != pSSLSock->pOutputBuffer)
                        DIGI_MEMMOVE(pSSLSock->pOutputBufferBase, pSSLSock->pOutputBuffer, pSSLSock->numBytesToSend);
                }

                pSSLSock->pOutputBuffer      = pSSLSock->pOutputBufferBase + pSSLSock->numBytesToSend;
                DIGI_MEMCPY(pSSLSock->pOutputBuffer, pSendBuffer, sendBufferLen);
                pSSLSock->pOutputBuffer      = pSSLSock->pOutputBufferBase;
                pSSLSock->numBytesToSend    += sendBufferLen;

                /* Sequence number overflowed. Perform renegotiation */
                if (0 == pSSLSock->ownSeqnum && (0 == (pSSLSock->ownSeqnumHigh & 0xffff)))
                {
                    DEBUG_PRINTNL(DEBUG_SSL_MESSAGES, (sbyte*)"sendDataDTLS() Sequence number overflow");
#if defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__)
                    status = SSLSOCK_initiateRehandshake(pSSLSock);
                    if (OK > status)
                    {
                        DEBUG_PRINTNL(DEBUG_SSL_MESSAGES, (sbyte*)"SSLSOCK_initiateRehandshake() failed");
                        goto exit;
                    }
#else
                    status = pSSLSock->server ? ERR_SSL_SERVER_RENEGOTIATE_NOT_ALLOWED : ERR_SSL_CLIENT_RENEGOTIATE_NOT_ALLOWED;
                    goto exit;
#endif
                }
                if (0 == dataSize)
                    goto exit;
            }
        }
        else
        {
            /* !!! SSL_FLAG_ENABLE_SEND_BUFFER should be set */
            goto exit;
        }
    }

exit:
    CRYPTO_FREE(pSSLSock->hwAccelCookie, TRUE, (void **)&pFreeBuffer);

    /* if successful, return the total number of input bytes sent */
    if (OK == status)
        status = (MSTATUS)numBytesSent;

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
    if (OK > status)
        DEBUG_ERROR(DEBUG_SSL_TRANSPORT, (sbyte*)"sendData() returns status = ", status);
#endif

    return status;
}


/*------------------------------------------------------------------*/

static void
resetReplayWindow(SSLSocket *pSSLSock)
{
    ubyte4 seqNum = pSSLSock->peerSeqnum;
    ubyte4 seqNumHigh = pSSLSock->peerSeqnumHigh & 0xffff;
    ubyte4 offset = DTLS_MAX_REPLAY_WINDOW_SIZE - 1;

    DIGI_MEMSET(pSSLSock->replayWindow, 0, sizeof(pSSLSock->replayWindow));
    if (0 == seqNumHigh && seqNum < offset)
        offset = seqNum;

    pSSLSock->windowStartSeqnum = seqNum - offset;
    pSSLSock->windowStartSeqnumHigh = pSSLSock->peerSeqnumHigh;
    if (seqNum < offset)
        pSSLSock->windowStartSeqnumHigh--;
    pSSLSock->replayWindow[offset / 8] = (ubyte)(1U << (offset % 8));
}

static MSTATUS
antiReplay(SSLSocket *pSSLSock, intBoolean commit)
{
    /* Anit-replay */
    MSTATUS status          = ERR_DTLS_DROP_REPLAY_RECORD;
    ubyte4  seqNum          = pSSLSock->peerSeqnum;
    ubyte4  seqNumHigh      = pSSLSock->peerSeqnumHigh & 0xffff;
    ubyte4  startSeqNum     = pSSLSock->windowStartSeqnum;
    ubyte4  startSeqNumHigh = pSSLSock->windowStartSeqnumHigh & 0xffff;
    ubyte4  diff            = 0xffffffffUL; /* difference between received sequence and left edge of the window */
    ubyte4  shift, i;

    if ((pSSLSock->peerSeqnumHigh >> 16) < (pSSLSock->windowStartSeqnumHigh >> 16))
        goto exit;

    if ((pSSLSock->peerSeqnumHigh >> 16) > (pSSLSock->windowStartSeqnumHigh >> 16))
    {
        if (commit)
        {
            resetReplayWindow(pSSLSock);
        }
        return OK;
    }

    if ((seqNumHigh  < startSeqNumHigh) ||
        ((seqNumHigh == startSeqNumHigh) && (seqNum < startSeqNum)))
    {
        goto exit;
    }

    if (seqNumHigh == startSeqNumHigh)
    {
        diff = seqNum - startSeqNum;
    }
    else if (seqNumHigh == startSeqNumHigh + 1)
    {
        if (seqNum < startSeqNum)
            diff = diff - startSeqNum + seqNum + 1;
    }

    if (DTLS_MAX_REPLAY_WINDOW_SIZE <= diff)
    {
        if (commit)
        {
            if (0xffffffffUL == diff)
            {
                resetReplayWindow(pSSLSock);
                return OK;
            }
            shift = diff - DTLS_MAX_REPLAY_WINDOW_SIZE + 1;
            if (shift >= DTLS_MAX_REPLAY_WINDOW_SIZE)
                DIGI_MEMSET(pSSLSock->replayWindow, 0, sizeof(pSSLSock->replayWindow));
            else
            {
                for (i = 0; i < DTLS_MAX_REPLAY_WINDOW_SIZE; i++)
                {
                    if (i + shift < DTLS_MAX_REPLAY_WINDOW_SIZE &&
                        (pSSLSock->replayWindow[(i + shift) / 8] & (1 << ((i + shift) % 8))))
                        pSSLSock->replayWindow[i / 8] |= (1 << (i % 8));
                    else
                        pSSLSock->replayWindow[i / 8] &= ~(1 << (i % 8));
                }
            }
            pSSLSock->windowStartSeqnum += shift;
            if (pSSLSock->windowStartSeqnum < shift)
                pSSLSock->windowStartSeqnumHigh++;
            pSSLSock->replayWindow[(DTLS_MAX_REPLAY_WINDOW_SIZE - 1) / 8] |=
                (1 << ((DTLS_MAX_REPLAY_WINDOW_SIZE - 1) % 8));
        }
        status = OK;
        goto exit;
    }

    if ((pSSLSock->replayWindow[diff / 8]) & (((ubyte)1) << (diff % 8)))
        goto exit;

    if (commit)
        pSSLSock->replayWindow[diff / 8] |= (((ubyte)1) << (diff % 8));

    status = OK;

exit:
    return status;
}

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_TLS13__
static MSTATUS maskRecordNumber(SSLSocket *pSSLSock, ubyte *pIn, ubyte4 len, ubyte *pCiphertext, intBoolean isEnc)
{
    MSTATUS status = ERR_NULL_POINTER, fstatus = OK;
    BulkCtx pCtx = NULL;
    const BulkHashAlgo *pDigestAlgo = NULL;
    ubyte *pKey = NULL;
    ubyte4 keyLen = 0;
    ubyte4 i = 0;
    ubyte *pSecret = NULL;

    /* caller is responsible for possible values of len = 1 or 2 and non-null input */

    if (NULL == pSSLSock->pHandshakeCipherSuite)
        goto exit;
 
    pDigestAlgo = pSSLSock->pHandshakeCipherSuite->pPRFHashAlgo;

    /* TODO prob create this key once and store in the sock */
    /* Section 4.2.3 */

#ifdef __ENABLE_DIGICERT_DTLS_SERVER__
    if (pSSLSock->server)
    {
        if (isEnc)
        {
            if ((ubyte2) 0x02 >= DTLS_OWNEPOCH(pSSLSock))
            {
                pSecret = pSSLSock->pServerHandshakeTrafficSecret;
            }
            else /* ((ubyte2) 0x03 <= DTLS_OWNEPOCH(pSSLSock)) */
            {
                pSecret = pSSLSock->pServerApplicationTrafficSecret;
            }
        }
        else
        {
#if defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
            if ((ubyte2) 0x01 == pSSLSock->currentPeerEpoch)
            {
                pSecret = pSSLSock->pClientEarlyTrafficSecret;
            }
            else
#endif
            if ((ubyte2) 0x02 >= pSSLSock->currentPeerEpoch)
            {
                pSecret = pSSLSock->pClientHandshakeTrafficSecret;
            }
            else /* ((ubyte2) 0x03 <= pSSLSock->currentPeerEpoch) */
            {
                pSecret = pSSLSock->pClientApplicationTrafficSecret;
            }
        }
    }
#endif

#ifdef __ENABLE_DIGICERT_DTLS_CLIENT__
    if (!pSSLSock->server)
    {
        if (isEnc)
        {
#if defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
            if ((ubyte2) 0x01 == DTLS_OWNEPOCH(pSSLSock))
            {
                pSecret = pSSLSock->pClientEarlyTrafficSecret;
            }
            else
#endif
            if ((ubyte2) 0x02 >= DTLS_OWNEPOCH(pSSLSock))
            {
                pSecret = pSSLSock->pClientHandshakeTrafficSecret;
            }
            else /* ((ubyte2) 0x03 <= DTLS_OWNEPOCH(pSSLSock)) */
            {
                pSecret = pSSLSock->pClientApplicationTrafficSecret;
            }
        }
        else
        {
            if ((ubyte2) 0x02 >= pSSLSock->currentPeerEpoch)
            {
                pSecret = pSSLSock->pServerHandshakeTrafficSecret;
            }
            else  /* ((ubyte2) 0x03 <= pSSLSock->currentPeerEpoch) */
            {
                pSecret = pSSLSock->pServerApplicationTrafficSecret;
            }
        }
    }
#endif

    status = SSLSOCK_hmacKdfExpandLabel(pSSLSock, pSecret, pDigestAlgo->digestSize, 
                                        (ubyte *) DTLS13_SN_KEY_LABEL, DTLS13_SN_KEY_LABEL_LEN, (ubyte *) "", 0, 
                                        pSSLSock->pHandshakeCipherSuite->keySize, &pKey, &keyLen);
    if (OK != status)
        goto exit;

    /* if AES GCM or CCM */
    if( 0x1301 == pSSLSock->pHandshakeCipherSuite->cipherSuiteId ||
        0x1302 == pSSLSock->pHandshakeCipherSuite->cipherSuiteId ||
        0x1304 == pSSLSock->pHandshakeCipherSuite->cipherSuiteId ||
        0x1305 == pSSLSock->pHandshakeCipherSuite->cipherSuiteId)
    {
        ubyte pCTCopy[AES_BLOCK_SIZE];

        /* We make mask but using AES in enc mode */
        pCtx = CRYPTO_INTERFACE_CreateAESECBCtx (MOC_SYM(pSSLSock->hwAccelCookie) pKey, keyLen, 1);
        if (NULL == pCtx)
        {
            status = ERR_MEM_ALLOC_FAIL;
            goto exit;
        }

        (void) DIGI_MEMCPY((ubyte *) pCTCopy, pCiphertext, AES_BLOCK_SIZE);
        status = CRYPTO_INTERFACE_DoAESECB (MOC_SYM(pSSLSock->hwAccelCookie) pCtx, (ubyte *) pCTCopy, AES_BLOCK_SIZE, 1);
        /* delete context irregardless of status */
        fstatus = CRYPTO_INTERFACE_DeleteAESCtx (MOC_SYM(pSSLSock->hwAccelCookie) &pCtx);
        if (OK == status)
            status = fstatus;

        if (OK != status)
        {
            (void) DIGI_MEMSET((ubyte *) pCTCopy, 0x00, AES_BLOCK_SIZE);
            goto exit;
        }
            
        for (; i < len; i++)
        {
            pIn[i] ^= pCTCopy[i];
        }

        (void) DIGI_MEMSET((ubyte *) pCTCopy, 0x00, AES_BLOCK_SIZE);
    }
#if defined(__ENABLE_DIGICERT_CHACHA20__) && defined(__ENABLE_DIGICERT_POLY1305__)
    else if (0x1303 == pSSLSock->pHandshakeCipherSuite->cipherSuiteId) /* chachapoly */
    {
        ubyte pKeyMat[48];
        ubyte mask[2] = {0};

        if (32 != keyLen)
        {
            status = ERR_INVALID_ARG;
            goto exit;
        }

        (void) DIGI_MEMCPY((ubyte *) pKeyMat, pKey, 32);
#ifdef __ENABLE_DIGICERT_DTLS13_CHACHA_SN_LEGACY__
        /* Byte-reversed counter: only interoperates with wolfSSL <= 5.6.x,
         * which read the counter as big endian on Linux. */
        pKeyMat[32] = pCiphertext[3];
        pKeyMat[33] = pCiphertext[2];
        pKeyMat[34] = pCiphertext[1];
        pKeyMat[35] = pCiphertext[0];
#else
        /* RFC 9147 section 4.2.3: counter is ciphertext[0..3] as a little
         * endian integer, which is also how the ChaCha20 context reads it. */
        pKeyMat[32] = pCiphertext[0];
        pKeyMat[33] = pCiphertext[1];
        pKeyMat[34] = pCiphertext[2];
        pKeyMat[35] = pCiphertext[3];
#endif
        (void) DIGI_MEMCPY((ubyte *) pKeyMat + 36, pCiphertext + 4, 12);
        
        pCtx = CRYPTO_INTERFACE_CreateChaCha20Ctx (MOC_SYM(pSSLSock->hwAccelCookie) (ubyte *) pKeyMat, 48, 1);
        /* done with pKeyMat array */
        (void) DIGI_MEMSET((ubyte *) pKeyMat, 0x00, 48);
        if (NULL == pCtx)
        {
            status = ERR_MEM_ALLOC_FAIL;
            goto exit;
        }
        
        /* Get the output of the block function by applying the stream cipher to an array of zeros */
        status = CRYPTO_INTERFACE_DoChaCha20 (MOC_SYM(pSSLSock->hwAccelCookie) pCtx, (ubyte *) mask, len, 1, NULL);
        /* delete context irregardless of status */
        fstatus = CRYPTO_INTERFACE_DeleteChaCha20Ctx (MOC_SYM(pSSLSock->hwAccelCookie) &pCtx);
        if (OK == status)
            status = fstatus;

        for (; i < len; i++)
        {
            pIn[i] ^= mask[i];
        }        
    }
#endif
    else
    {
        status = ERR_SSL_NO_CIPHER_MATCH;
        goto exit;
    }

    /* status = OK; is already set */

exit:

    if (NULL != pKey)
    {
        (void) DIGI_MEMSET_FREE(&pKey, keyLen);
    }

    return status;
}

/*------------------------------------------------------------------*/

static MSTATUS reconstructSeqNum(SSLSocket *pSSLSock, ubyte *pSeqNum, ubyte4 len)
{
    MSTATUS status = OK;
    ubyte2 existing; /* existing last one or two bytes */
    ubyte2 new;      /* new ones to replace them */
    ubyte2 bound;
    ubyte4 mask;
    ubyte2 seqNumHigh = (ubyte2) (pSSLSock->peerSeqnumHigh & 0xffff);
    ubyte4 seqNumLow = pSSLSock->peerSeqnum;
    ubyte2 temp;

    if (2 == len)
    {
        existing = (ubyte2) seqNumLow & (ubyte2) 0xffff;
        new = ((ubyte2) pSeqNum[0]) << 8 | (ubyte2) pSeqNum[1];
        bound = (ubyte2) 0x8000;
        mask = 0xffff0000;
    }
    else
    {
        existing = (ubyte2) seqNumLow & (ubyte2) 0xff;
        new = (ubyte2) pSeqNum[0];
        bound = (ubyte2) 0x80;
        mask = 0xffffff00;
    }

    /* replace the last one or two bytes */
    pSSLSock->peerSeqnum &= mask;
    pSSLSock->peerSeqnum |= (ubyte4) new;
    
    /* If our value went up by too much, say 0x00 going to 0xff in a len=1 case,
       then assume it was actually a decrease overall, ie 0x...100 going to 0x...0ff */
    if (existing <= new)
    {
        if(new - existing >= bound)
        {
            /* subtract 1 from the higher order bytes if non-zero, use seqNumLow as old value */
            seqNumLow = pSSLSock->peerSeqnum;

            pSSLSock->peerSeqnum -= (((ubyte4) bound) << 1);

            /* check if we need to borrow from the higher word */
            if (pSSLSock->peerSeqnum > seqNumLow)
            {
                temp = seqNumHigh; /* old value */
                seqNumHigh -= 1;

                if (seqNumHigh > temp) /* no more bytes to borrow from */
                {
                    status = ERR_SSL_PROTOCOL_RECEIVE_RECORD;
                    goto exit;
                }
                else
                {
                    pSSLSock->peerSeqnumHigh &= 0xffff0000;
                    pSSLSock->peerSeqnumHigh |= (ubyte4) seqNumHigh;
                }
            }
        }
    }
    else /* If our value when down by too much assume it's a rollover, say like 0xff going to 0x100 */
    {
        if (existing - new >= bound)
        {
            /* add 1 to the higher order bytes if not all 0xff, use seqNumLow as old value */
            seqNumLow = pSSLSock->peerSeqnum;

            pSSLSock->peerSeqnum += (((ubyte4) bound) << 1);

            /* check if we need to carry to the higher word */
            if (pSSLSock->peerSeqnum < seqNumLow)
            {
                temp = seqNumHigh; /* old value */
                seqNumHigh += 1;

                if (seqNumHigh < temp) /* no more bytes to borrow from */
                {
                    status = ERR_SSL_PROTOCOL_RECEIVE_RECORD;
                    goto exit;
                }
                else
                {
                    pSSLSock->peerSeqnumHigh &= 0xffff0000;
                    pSSLSock->peerSeqnumHigh |= (ubyte4) seqNumHigh;
                }
            }
        }
    }

exit:

    return status;
}

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_TLS13__) && defined(__ENABLE_DIGICERT_TLS13_PSK__) && \
    defined(__ENABLE_DIGICERT_TLS13_0RTT__) && defined(__ENABLE_DIGICERT_DTLS_SERVER__)
static MSTATUS swapEpochKeys(SSLSocket *pSSLSock)
{
    ubyte4 currentPeerEpoch;
    ubyte4 peerSeqnumHigh;
    ubyte4 peerSeqnum;
    BulkCtx pBulkCtx;
    ubyte pIv[16];

    if (!pSSLSock->server)
    {
        return ERR_SSL_PROTOCOL_BAD_STATE;
    }

    /* copy current state */
    currentPeerEpoch = pSSLSock->currentPeerEpoch;
    peerSeqnumHigh = pSSLSock->peerSeqnumHigh;
    peerSeqnum = pSSLSock->peerSeqnum;
    pBulkCtx = pSSLSock->clientBulkCtx;
    DIGI_MEMCPY(pIv, pSSLSock->clientIV, pSSLSock->pHandshakeCipherSuite->pCipherAlgo->blockOrFixedIVSize);

    /* override current state with backed up state */
    pSSLSock->currentPeerEpoch = pSSLSock->earlyDataEpochKeys.currentPeerEpoch;
    pSSLSock->peerSeqnumHigh = pSSLSock->earlyDataEpochKeys.peerSeqnumHigh;
    pSSLSock->peerSeqnum = pSSLSock->earlyDataEpochKeys.peerSeqnum;
    pSSLSock->clientBulkCtx = pSSLSock->earlyDataEpochKeys.pBulkCtx;
    DIGI_MEMCPY(pSSLSock->clientIV, pSSLSock->earlyDataEpochKeys.pIv,
        pSSLSock->pHandshakeCipherSuite->pCipherAlgo->blockOrFixedIVSize);

    /* store copied state */
    pSSLSock->earlyDataEpochKeys.currentPeerEpoch = currentPeerEpoch;
    pSSLSock->earlyDataEpochKeys.peerSeqnumHigh = peerSeqnumHigh;
    pSSLSock->earlyDataEpochKeys.peerSeqnum = peerSeqnum;
    pSSLSock->earlyDataEpochKeys.pBulkCtx = pBulkCtx;
    DIGI_MEMCPY(pSSLSock->earlyDataEpochKeys.pIv, pIv, pSSLSock->pHandshakeCipherSuite->pCipherAlgo->blockOrFixedIVSize);
    return OK;
};
#endif

/*------------------------------------------------------------------*/

static MSTATUS SSL_SOCK_receiveDTLS13Record(SSLSocket* pSSLSock, ubyte* pSRH,
                                            ubyte2 *pSRHLen,
                                            ubyte **ppPacketPayload,
                                            ubyte4 *pPacketLength)
{
    MSTATUS status = OK;
    ubyte pSeqNum[2];
    ubyte4 seqNumLen;
    ubyte4 sizeofRecordHeader = 1; /* at least the first byte */
    /* ubyte4 connIdLen = 0; */
    byteBoolean hasLen;
    ubyte2 epochBits;
   
    if (SSL_ASYNC_RECEIVE_RECORD_2 == SSL_RX_RECORD_STATE(pSSLSock))
        goto nextState;

    /* we don't know the record Header size until we check the first byte.
       stay on state 1 */
    status = recvAll(pSSLSock, (sbyte *)pSRH, 1,
                     SSL_ASYNC_RECEIVE_RECORD_1, SSL_ASYNC_RECEIVE_RECORD_1,
                     ppPacketPayload, pPacketLength);
    if (OK != status || SSL_ASYNC_RECEIVE_RECORD_1 != SSL_RX_RECORD_STATE(pSSLSock))
        goto exit;

    /* first three bits already checked to be 001, check rest of the bits */
    if (pSRH[0] & DTLS13_CONN_ID_BIT)
    {
        status = ERR_SSL_NOT_SUPPORTED;
        goto exit;
    }
    /*
    else
    {
        connIdLen = 0;
    }
    sizeofRecordHeader += connIdLen; */
    
    if (pSRH[0] & DTLS13_SEQ_LEN_BIT)
    {
        seqNumLen = 2;
    }
    else
    {
        seqNumLen = 1;
    }
    sizeofRecordHeader += seqNumLen;

    if (pSRH[0] & DTLS13_LEN_BIT)
    {
        sizeofRecordHeader += 2;
        hasLen = TRUE;
    }
    else
    {
        hasLen = FALSE;
    }

    epochBits = (ubyte2) (pSRH[0] & DTLS13_EPOCH_BITS);

#if defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
    if (0x01 == pSSLSock->currentPeerEpoch && 0x01 == epochBits)
    {
#if defined(__ENABLE_DIGICERT_DTLS_SERVER__)
        if (pSSLSock->earlyDataExtAccepted && pSSLSock->server &&
            FALSE == pSSLSock->earlyDataEpochKeys.disableEpoch)
        {
            if (TRUE == pSSLSock->earlyDataEpochKeys.isSet)
            {
                swapEpochKeys(pSSLSock);
                pSSLSock->earlyDataEpochKeys.needToRevert = TRUE;
            }
        }
        else
#endif
        {
            /* use ERR_SSL_PROTOCOL_BAD_STATE as a flag indicating wrong epoch */
            status = ERR_SSL_PROTOCOL_BAD_STATE;
            goto exit;
        }
    }
    else
#endif
    {
#if defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__) && \
    defined(__ENABLE_DIGICERT_DTLS_SERVER__)
        if (!pSSLSock->earlyDataEpochKeys.disableEpoch &&
            SSL_BEGIN == SSL_REMOTE_HANDSHAKE_STATE(pSSLSock) && pSSLSock->earlyDataExtAccepted &&
            (0x01 == DTLS_PEEREPOCH(pSSLSock)) && 0x02 == epochBits)
        {
            if (pSSLSock->server && !pSSLSock->earlyDataEpochKeys.pBulkCtx)
            {
                /* store epoch 1 keys in case we need them in the future */
                pSSLSock->earlyDataEpochKeys.pBulkCtx = pSSLSock->clientBulkCtx;
                pSSLSock->clientBulkCtx = NULL;
                DIGI_MEMCPY(pSSLSock->earlyDataEpochKeys.pIv, pSSLSock->clientIV,
                    pSSLSock->pHandshakeCipherSuite->pCipherAlgo->blockOrFixedIVSize);

                pSSLSock->earlyDataEpochKeys.isSet = TRUE;
                pSSLSock->earlyDataEpochKeys.needToRevert = FALSE;

                pSSLSock->earlyDataEpochKeys.peerSeqnumHigh = pSSLSock->peerSeqnumHigh;
                pSSLSock->earlyDataEpochKeys.peerSeqnum = pSSLSock->peerSeqnum;
                pSSLSock->earlyDataEpochKeys.currentPeerEpoch = pSSLSock->currentPeerEpoch;

                /* generate epoch 2 keys */
                pSSLSock->peerSeqnumHigh = 0x20000;
                pSSLSock->peerSeqnum = 0;
                pSSLSock->currentPeerEpoch = 0x02;

                status = SSLSOCK_setClientTrafficKeyMaterial(pSSLSock,
                                    pSSLSock->pClientHandshakeTrafficSecret);
                if (OK != status)
                    goto exit;
            }
        }
        else
#endif
        {
            /* check if the epoch is wrong */
            if ((DTLS_PEEREPOCH(pSSLSock) & DTLS13_EPOCH_BITS) != epochBits)
            {
                /* if we received a keyupdate request and we send an ACK in response,
                * then if we receive mesage with epoch value (DTLS_PEEREPOCH(pSSLSock) + 1
                * update keys.
                */
                if (pSSLSock->keyUpdateMessageReceived &&
                    (((DTLS_PEEREPOCH(pSSLSock) + 1) & DTLS13_EPOCH_BITS) == epochBits))
                {
                    /* we can reset variables to receive next */
                    pSSLSock->keyUpdateMessageReceived = FALSE;
                    /* Update the keys for sender of this message
                    * If Client sent this, update the client receive keys on Server
                    * If Server sent this, update the server receive keys on Client
                    */
                    if (pSSLSock->server)
                    {
                        if (OK > (status = SSLSOCK_pskUpdateClientTrafficSecret(pSSLSock)))
                        {
                            goto exit;
                        }

                        if (OK > (status = SSLSOCK_setClientTrafficKeyMaterial(pSSLSock,
                                            pSSLSock->pClientApplicationTrafficSecret)))
                        {
                            goto exit;
                        }
                    }
                    else
                    {
                        if (OK > (status = SSLSOCK_pskUpdateServerTrafficSecret(pSSLSock)))
                        {
                            goto exit;
                        }

                        if (OK > (status = SSLSOCK_setServerTrafficKeyMaterial(pSSLSock,
                                            pSSLSock->pServerApplicationTrafficSecret)))
                        {
                            goto exit;
                        }
                    }

                    /* increment peerSeqnumHigh and reset peerSeqnum */
                    pSSLSock->peerSeqnumHigh = 0xffff0000 & (pSSLSock->peerSeqnumHigh + 0x10000);
                    pSSLSock->currentPeerEpoch++;
                    pSSLSock->peerSeqnum = 0;
                }
                else
                {
                    if (pSSLSock->server && DTLS_PEEREPOCH(pSSLSock) == 0x03 && epochBits == 0x02)
                    {
                        status = sendACK(pSSLSock, pSSLSock->pRecvRecords, pSSLSock->recvRecordsLen);
                        if (OK != status)
                            goto exit;
                    }

                    /* use ERR_SSL_PROTOCOL_BAD_STATE as a flag indicating wrong epoch */
                    status = ERR_SSL_PROTOCOL_BAD_STATE;
                    goto exit;
                }
            }
        }
    }

    /* we don't know the record Header size until we check the first byte */
    status = recvAll(pSSLSock, (sbyte *)pSRH + 1, sizeofRecordHeader - 1,
                     SSL_ASYNC_RECEIVE_RECORD_1, SSL_ASYNC_RECEIVE_RECORD_2,
                     ppPacketPayload, pPacketLength);

    /* check for errors and the state change */
    if ((OK > status) || (SSL_ASYNC_RECEIVE_RECORD_1 == SSL_RX_RECORD_STATE(pSSLSock)))
        goto exit;

    status = ERR_SSL_PROTOCOL_RECEIVE_RECORD;

    if (hasLen)
    {
        pSSLSock->recordSize = getShortValue(pSRH + sizeofRecordHeader - 2);
    }
    else /* If no length it has to be the rest of the packet */
    {
        pSSLSock->recordSize = (sbyte4) (*pPacketLength);
    }

    if ((SSL_MAX_RECORDSIZE < pSSLSock->recordSize) || (0 > pSSLSock->recordSize))
    {
#ifdef SSL_MESG_TOO_LONG_COUNTER
        if (SSL_MAX_RECORDSIZE < pSSLSock->recordSize)
        {
            SSL_MESG_TOO_LONG_COUNTER(1);        /* increment counter by 1 */
        }
#endif
        /* buffer overrun (attack?) */
        goto exit;
    }

    if (pSSLSock->recordSize < AES_BLOCK_SIZE || *pPacketLength < AES_BLOCK_SIZE)
    {
        status = ERR_SSL_PROTOCOL_RECEIVE_RECORD;
        goto exit;
    }
    status = maskRecordNumber(pSSLSock, pSRH + 1 /* + connIdLen */, seqNumLen, *ppPacketPayload, 0);
    if (OK != status)
        goto exit;
         
    /* This call will set the seq num in the pSSLSock */
    status = reconstructSeqNum(pSSLSock, pSRH + 1 /* + connIdLen */, seqNumLen);
    if (OK != status)
        goto exit;

#if defined(__ENABLE_DIGICERT_DTLS_SERVER__) && defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
    if (pSSLSock->server && epochBits == 0x03 && DTLS_PEEREPOCH(pSSLSock) == 0x03)
    {
        if(TRUE == pSSLSock->earlyDataEpochKeys.isSet)
        {
            pSSLSock->pHandshakeCipherSuite->pCipherAlgo->deleteCtxFunc(
                MOC_SYM(pSSLSock->hwAccelCookie) &(pSSLSock->earlyDataEpochKeys.pBulkCtx));
            pSSLSock->earlyDataEpochKeys.isSet = FALSE;
            pSSLSock->earlyDataEpochKeys.disableEpoch = TRUE;
        }

        /* we successfully decrypted epoch 3 record, we can clear ack since it has
         * been received */
        if (pSSLSock->receivedFinished)
        {
            freeReceivedRecords(pSSLSock);
            pSSLSock->receivedFinished = FALSE;
        }
    }
#endif

    /* grow buffer support here */
    if (OK > (status = checkBuffer(pSSLSock, pSSLSock->recordSize, sizeofRecordHeader)))
        goto exit;

    /* Keep track of the header length */
    *pSRHLen = (ubyte2) sizeofRecordHeader;

nextState:
    status = recvAll(pSSLSock, pSSLSock->pReceiveBuffer, pSSLSock->recordSize,
                     SSL_ASYNC_RECEIVE_RECORD_2, SSL_ASYNC_RECEIVE_RECORD_COMPLETED,
                     ppPacketPayload, pPacketLength);

exit:
#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
    if (OK > status && ERR_SSL_PROTOCOL_BAD_STATE != status)
        DEBUG_ERROR(DEBUG_SSL_TRANSPORT, (sbyte*)"SSL_SOCK_receiveDTLS13Record() returns status = ", status);
#endif

    return status;
}

/*********************************************************************/

static MSTATUS
processKeyUpdateRequestDTLS(SSLSocket *pSSLSock, ubyte *pMsg, ubyte2 msgLen)
{
    ubyte4 sizeofHandshakeHeader;
    MSTATUS status = OK;
    RecordListNodePtr pNode;

#if (defined(__ENABLE_DIGICERT_DTLS_CLIENT__) || defined(__ENABLE_DIGICERT_DTLS_SERVER__))
    if (!pSSLSock->isDTLS)
    {
        /* DTLS is NOT supported */
        status = ERR_SSL_NOT_SUPPORTED;
        goto exit;
    }
    else
#endif
    {
        sizeofHandshakeHeader = sizeof(DTLSHandshakeHeader);
    }

    pMsg   += sizeofHandshakeHeader;
    msgLen -= sizeofHandshakeHeader;

    if (msgLen != 1)
    {
        status = ERR_SSL_INVALID_MSG_SIZE;
        goto exit;
    }

#ifdef __ENABLE_ALL_DEBUGGING__
    DEBUG_PRINTNL(DEBUG_SSL_TRANSPORT, (sbyte*)" Key Update");
    PrintBytes(pMsg, msgLen);
#endif

    pSSLSock->keyUpdateMessageReceived = TRUE;
    if (*pMsg == keyUpdateRequest_requested)
    {
        pSSLSock->sendKeyUpdateResponse = TRUE;
    }
    else if (*pMsg != keyUpdateRequest_not_requested)
    {
        status = ERR_SSL_FATAL_ALERT;
#ifdef __ENABLE_DIGICERT_SSL_ALERTS__
        SSLSOCK_sendAlert(pSSLSock, TRUE, SSL_ALERT_ILLEGAL_PARAMETER, SSLALERTLEVEL_FATAL);
#endif
        goto exit;
    }

    status = addReceivedRecordNode(pSSLSock, kKeyUpdate);

exit:
    return status;
}

/* sendKeyUpdateRequest function :
 * - Constructs Key Update message with the value of request_update field passed in.
 * - Send the message, encrypting it using current keys
 * - Computes new sender keys and updates the current sender keys
 */
extern MSTATUS
SSLSOCK_sendKeyUpdateRequestDTLS(SSLSocket *pSSLSock, ubyte isRequest)
{
    MSTATUS status = OK;
    ubyte4 sizeofRecordHeader;
    ubyte4 sizeofHandshakeRecord;
    ubyte4 sizeofHandshakeHeader;
    ubyte* pHSH;
    ubyte* pSRH;
    ubyte *pTemp = NULL;

    sizeofRecordHeader    = 5;
    sizeofHandshakeHeader = sizeof(DTLSHandshakeHeader);
    sizeofHandshakeRecord = sizeofHandshakeHeader + sizeofRecordHeader;

    pSSLSock->bufIndex   = 0;
    pSSLSock->numBuffers = 1;

    if (keyUpdateRequest_requested == pSSLSock->keyUpdateRequested)
    {
        /* we are already waiting for a response */
        return OK;
    }

    if (pSSLSock->buffers[0].pHeader != NULL)
    {
        CRYPTO_FREE(pSSLSock->hwAccelCookie, TRUE, (void **)&(pSSLSock->buffers[0].pHeader));
    }

    pSSLSock->buffers[0].data    = NULL;
    pSSLSock->buffers[0].length  = (ubyte2)(sizeofHandshakeRecord + 1/* request_update */);

	if (OK > (status = CRYPTO_ALLOC(pSSLSock->hwAccelCookie, pSSLSock->buffers[0].length, TRUE, (void **)&(pSSLSock->buffers[0].pHeader))))
        goto exit;

    pSRH = pSSLSock->buffers[0].pHeader;

    pSSLSock->buffers[0].data = pSSLSock->buffers[0].pHeader + sizeofRecordHeader;
    pHSH = pSSLSock->buffers[0].data;

    setMediumValue(((DTLSHandshakeHeader *)pHSH)->handshakeSize, (ubyte2)(pSSLSock->buffers[0].length  - sizeofHandshakeRecord));
    ((DTLSHandshakeHeader *)pHSH)->handshakeType = SSL_KEY_UPDATE;

    DTLS_SET_HANDSHAKE_HEADER_EXTRA(((DTLSHandshakeHeader *)pHSH), pSSLSock->nextSendSeq++, (ubyte2)(pSSLSock->buffers[0].length - sizeof(DTLSHandshakeRecord)));

    pTemp = pHSH;
    pTemp += sizeofHandshakeHeader;
    if (isRequest)
    {
        *pTemp = keyUpdateRequest_requested;
        pSSLSock->keyUpdateMessageSent = TRUE;
    }
    else
    {
        *pTemp = keyUpdateRequest_not_requested;
    }

#ifdef __ENABLE_ALL_DEBUGGING__
    DEBUG_PRINTNL(DEBUG_SSL_TRANSPORT, (sbyte*)" Key Update");
    PrintBytes(pSSLSock->buffers[0].data, pSSLSock->buffers[0].length - sizeofRecordHeader);
#endif

    if (OK > (status = SSLSOCK_sendEncryptedHandshakeBuffer(pSSLSock)))
    {
        goto exit;
    }

    pSSLSock->postHandshakeState[kKeyUpdate].state = kDtlsWaiting;
    TIMER_unTimer((void *)pSSLSock, pSSLSock->postHandshakeState[kKeyUpdate].msgTimer);
    pSSLSock->postHandshakeState[kKeyUpdate].msgTimeout = 1000;
    TIMER_queueTimer((void*)pSSLSock, pSSLSock->postHandshakeState[kKeyUpdate].msgTimer, pSSLSock->postHandshakeState[kKeyUpdate].msgTimeout/1000, 0);

exit:
    /* free the buffers */
    if (pSSLSock->buffers[0].pHeader)
    {
        CRYPTO_FREE(pSSLSock->hwAccelCookie, TRUE, (void **)&(pSSLSock->buffers[0].pHeader));
    }

    return status;
}

#endif /* __ENABLE_DIGICERT_TLS13__ */

#endif /* (defined(__ENABLE_DIGICERT_DTLS_SERVER__) || defined(__ENABLE_DIGICERT_DTLS_CLIENT__)) */

#endif
