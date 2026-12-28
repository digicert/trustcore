/*
 * dtls_client.inc
 *
 * DTLS Client Specific Functionality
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
#ifndef __DTLS_CLIENT_INC__
#define __DTLS_CLIENT_INC__

#include "../../ssl/ssl.h"
#include "../../ssl/sslsock.h"
#include "../../ssl/sslsock_priv.h"
#include "../../common/timer.h"

#if (defined(__ENABLE_DIGICERT_DTLS_CLIENT__))

static MSTATUS
SSLSOCK_setClientTrafficKeyMaterial(SSLSocket *pSSLSock, ubyte *pSecret);
static MSTATUS SSL_CLIENT_sendClientResponseBlock(SSLSocket* pSSLSock);
extern sbyte4  SSL_findConnectionInstance(SSLSocket *pSSLSock);
#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__))
static MSTATUS resetRetransmissionSessionInfo(SSLSocket *pSSLSock);
#endif
static MSTATUS releaseRetransmissionBuffer(SSLSocket *pSSLSock);
static MSTATUS addDataToRetransmissionBuffer(SSLSocket *pSSLSock, ubyte recordType, const sbyte* data, sbyte4 dataSize);
extern MSTATUS defragment(SSLSocket *pSSLSock, intBoolean isPostHandshake);
static MSTATUS
processCertificateRequest3(SSLSocket* pSSLSock, ubyte* pSHSH, ubyte2 recLen);

#if (defined(__ENABLE_DIGICERT_TLS13__))
static MSTATUS sendACK(SSLSocket* pSSLSock, RecordListNodePtr pRecords, ubyte4 recordsLen);
static MSTATUS freeStateRecvRecords(PostHandshakeState *pState);
static MSTATUS processKeyUpdateRequestDTLS(SSLSocket *pSSLSock, ubyte *pMsg, ubyte2 msgLen);
MSTATUS SSLSOCK_sendKeyUpdateRequestDTLS(SSLSocket *pSSLSock, ubyte isRequest);
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__))
extern MSTATUS processNewSessionTicket(SSLSocket *pSSLSock, ubyte *pMsg, ubyte2 msgLen);
#endif
#endif

/*------------------------------------------------------------------*/

extern MSTATUS
processServerHelloVerifyRequest(SSLSocket *pSSLSock, ubyte* pHelloVerifyRequest, ubyte4 length)
{
    MSTATUS status = OK;
    ubyte*  pTemp;

    /* first bytes are the version picked by the server */
    if (length < 3)
        return ERR_SSL_PROTOCOL_BAD_LENGTH;

    pTemp = pHelloVerifyRequest;

    if ( *pTemp++ != DTLS1_MAJORVERSION )
    {
        return ERR_SSL_PROTOCOL_VERSION;
    }

    /* Version number from server ignored during helloVerify request
     * pSSLSock->sslMinorVersion is used as negotiated version From RFC 6347(Section 4.2.1):
     * In particular, DTLS 1.2 clients MUST NOT assume that because the server uses version 1.0 in
     * the HelloVerifyRequest that the server is not DTLS 1.2 or that it  will eventually
     * negotiate DTLS 1.0 rather than DTLS 1.2.
     */
    pTemp++;

    pSSLSock->helloCookieLen = *pTemp++;
    if (pSSLSock->helloCookieLen > CERT_MAXDIGESTSIZE ||
        pSSLSock->helloCookieLen > length - 3)
    {
        status = ERR_DTLS_BAD_HELLO_COOKIE;
        goto exit;
    }
    DIGI_MEMCPY(pSSLSock->helloCookie, pTemp, pSSLSock->helloCookieLen);

exit:
    return status;
}

/*------------------------------------------------------------------*/

static MSTATUS
dtlsHandleClientHandshakeMessages(SSLSocket *pSSLSock)
{
    ubyte2  recordLen = pSSLSock->recordSize;
    sbyte*  pMsg    = pSSLSock->pReceiveBuffer;
    MSTATUS status  = OK;
    DTLSHandshakeHeader* pSHSH = (DTLSHandshakeHeader *)pMsg;
    ubyte2 msgSeq;

    /* since SSL_HELLO_REQUEST and SSL_SERVER_HELLO both has message sequence of 0 */
    /* we should ignore SSL_HELLO_REQUEST if we already received it */
    if ((SSL_HELLO_REQUEST == pSHSH->handshakeType) && (kSslReceiveHelloInitState0 == SSL_HANDSHAKE_STATE(pSSLSock)))
        goto exit;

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
            pSSLSock->pReceiveBuffer = (sbyte*)pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq-pSSLSock->msgBase].ptr;
            pSSLSock->recordSize = pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq-pSSLSock->msgBase].recordSize;
            if (OK > (status = handleClientHandshakeMessages(pSSLSock)))
            {
                FREE(pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq-pSSLSock->msgBase].ptr);
                pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq-pSSLSock->msgBase].ptr = NULL;
                pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq-pSSLSock->msgBase].recordSize = 0;
                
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
            FREE(pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq-pSSLSock->msgBase].ptr);
            pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq-pSSLSock->msgBase].ptr = NULL;
            pSSLSock->msgBufferDescrs[pSSLSock->nextRecvSeq-pSSLSock->msgBase].recordSize = 0;

            pSSLSock->nextRecvSeq++;
        }
        pSSLSock->pReceiveBuffer = pMsg;
        pSSLSock->recordSize = recordLen;
    }
exit:
    return status;
}

/*------------------------------------------------------------------*/

/* this routine is called at either
 * 1. client start
 * or 2. receive
 * start at the DTLS_TIMER_STATE == kDtlsPreparing
 */
static MSTATUS
SSL_SOCK_clientHandshakeDTLS(SSLSocket* pSSLSock, intBoolean isWriter)
{
    MSTATUS status = OK;

    /* NOTE: the following is a strange requirement. why wouldn't this routine accumulate sending buffer??? */
#if 1   /*!!!! this needs to happen by the caller */
    /* handle any data pending on a send */
    if ((NULL != pSSLSock->pOutputBuffer) &&
        (!(SSL_FLAG_ENABLE_SEND_BUFFER & pSSLSock->runtimeFlags)))
    {
        goto exit;
    }
#endif

    do
    {

        switch (DTLS_TIMER_STATE(pSSLSock))
        {
            case kDtlsPreparing:
                switch (SSL_HANDSHAKE_STATE(pSSLSock))
                {
                    case kSslReceiveHelloInitState:
                    case kSslReceiveHelloInitState0:
                    {
#if defined(__ENABLE_DIGICERT_CRYPTO_INTERFACE__)
                        CRYPTO_INTERFACE_MD5Init_m(MOC_HASH(pSSLSock->hwAccelCookie) pSSLSock->pMd5Ctx);
                        CRYPTO_INTERFACE_SHA1_initDigest(MOC_HASH(pSSLSock->hwAccelCookie) pSSLSock->pShaCtx);
#else
                        MD5init_HandShake(MOC_HASH(pSSLSock->hwAccelCookie) pSSLSock->pMd5Ctx);
                        SHA1_initDigestHandShake(MOC_HASH(pSSLSock->hwAccelCookie) pSSLSock->pShaCtx);
#endif
   
#ifdef __ENABLE_DIGICERT_TLS13__
                        if (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion && pSSLSock->helloRetryRequest
                              && !pSSLSock->roleSpecificInfo.client.isSupportedVersionPresent)
                        {
                            /* RFC 4.1.4 : Hello Retry Request
                            * The server's extensions MUST contain "supported_versions" and
                            * otherwise the server SHOULD send only the extensions necessary for
                            * the client to generate a correct ClientHello pair.
                            */
                            status = ERR_SSL_FATAL_ALERT;
#ifdef __ENABLE_DIGICERT_SSL_ALERTS__
                            SSLSOCK_sendAlert(pSSLSock, FALSE /* Key share not exchanged */,
                                            SSL_ALERT_ILLEGAL_PARAMETER, SSLALERTLEVEL_FATAL);
#endif
                            DIGI_MEMSET(pSSLSock->helloCookie, 0, pSSLSock->helloCookieLen);
                            pSSLSock->helloCookieLen = 0;

                            break;                        
                        }
#endif 
                        status = SSL_CLIENT_sendClientHello(pSSLSock);
                        if (OK != status)
                            break;
                   
#ifdef __ENABLE_DIGICERT_TLS13__
                        if (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion && pSSLSock->helloRetryRequest)
                        {
                            /* set reply sent bit so that hrr buffer will get cleaned up */
                            pSSLSock->roleSpecificInfo.client.hrr = TLS13_HRR_SET_REPLY_TX(pSSLSock);
                            DIGI_MEMSET(pSSLSock->helloCookie, 0, pSSLSock->helloCookieLen);
                            pSSLSock->helloCookieLen = 0;

#if defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
                            /* The negotiated version is DTLS 1.3 and we have early data to send */
                            if (TRUE == pSSLSock->sendEarlyData)
                            {
                                /* Move us to epoch 1 */
                                pSSLSock->ownSeqnum = 0;
                                pSSLSock->ownSeqnumHigh = 0x10000;
                                pSSLSock->retransCipherInfo.pOldCipherSuite = pSSLSock->pActiveOwnCipherSuite;
                                pSSLSock->retransCipherInfo.oldBulkCtx = pSSLSock->clientBulkCtx;
                                pSSLSock->pActiveOwnCipherSuite = pSSLSock->pHandshakeCipherSuite;

                                if (OK > (status = SSL_SOCK_sendEarlyData(pSSLSock)))
                                {
                                    goto exit;
                                }
                                SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveUntil;
                            }
                            else
#endif
                            {
                                /* NOTE: we want to distinguish when we have already processed
                                * server HelloVerifyRequest, using kSslReceiveHelloInitState0 */
                                if (kSslReceiveHelloInitState0 == SSL_HANDSHAKE_STATE(pSSLSock))
                                {
                                    SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloState;
                                } 
                                else
                                {
                                    SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloInitState0;
                                }
                            } 
                        }
                        else
#endif
                        {
                            /* NOTE: we want to distinguish when we have already processed
                            * server HelloVerifyRequest, using kSslReceiveHelloInitState0 */
                            if (kSslReceiveHelloInitState0 == SSL_HANDSHAKE_STATE(pSSLSock))
                            {
                                SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloState;
                            } 
                            else
                            {
                                SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloInitState0;
                            }
                        }

                        DTLS_TIMER_STATE(pSSLSock) = kDtlsSending;

                        break;
                    }

                    case kSslReceiveHelloState:
                    {
                        if (OK > (status = SSL_CLIENT_sendClientResponseBlock(pSSLSock)))
                            goto exit;

                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloState1;

                        /* FALL-THROUGH: preparing a whole flight */
                    }

                    case kSslReceiveHelloState1:
                    {

#ifdef __ENABLE_DIGICERT_TLS13__
                        if (DTLS13_MINORVERSION < pSSLSock->sslMinorVersion)
#endif
                        {
                            if (OK > (status = sendChangeCipherSpec(pSSLSock)))
                                goto exit;
                
                            if (OK > (status = SSL_SOCK_setClientKeyMaterial(pSSLSock)))
                                goto exit;
                        }

                        /* record the existing ciphersuite for re-transmission */
                        pSSLSock->retransCipherInfo.pOldCipherSuite = pSSLSock->pActiveOwnCipherSuite;
                        pSSLSock->pActiveOwnCipherSuite = pSSLSock->pHandshakeCipherSuite;

                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloState2;

                        /* FALL-THROUGH */
                    }

                    case kSslReceiveHelloState2:
                    {
                        status = sendFinished(pSSLSock);
                        if (OK > status)
                            goto exit;

                        /* For DTLS1.3 move us now to epoch 3 */
#if defined(__ENABLE_DIGICERT_TLS13__)
                        if (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion)
                        {
#if defined(__ENABLE_DIGICERT_TLS13_PSK__)
                                /* Calculate the master_resumption_secret */
                                if (OK > (status = SSLSOCK_pskCalcResumptionMasterSecret(pSSLSock,
                                                    pSSLSock->pHandshakeCipherSuite->pPRFHashAlgo)))
                                {
                                    break;
                                }
#endif
                            SSL_HANDSHAKE_STATE(pSSLSock) = kSslOpenState;
                        }
                        else
#endif
                        {
                            SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveUntil;
                        }

                        DTLS_TIMER_STATE(pSSLSock) = kDtlsSending;
                        break;
                    }

                    case kSslReceiveUntilResume1:
                    {
#ifdef __ENABLE_DIGICERT_TLS13__
                        if (DTLS13_MINORVERSION < pSSLSock->sslMinorVersion)
#endif
                        {
                            if (OK > (status = sendChangeCipherSpec(pSSLSock)))
                                goto exit;

                            if (OK > (status = SSL_SOCK_setClientKeyMaterial(pSSLSock)))
                                goto exit;
                        }

                        /* record the existing ciphersuite for re-transmission */
                        pSSLSock->retransCipherInfo.pOldCipherSuite = pSSLSock->pActiveOwnCipherSuite;
                        pSSLSock->pActiveOwnCipherSuite = pSSLSock->pHandshakeCipherSuite;

                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveUntilResume2;

                        /* FALL-THROUGH */
                    }

                    case kSslReceiveUntilResume2:
                    {
                        status = sendFinished(pSSLSock);
                        if (OK > status)
                            goto exit;

                        /* For DTLS1.3 move us now to epoch 3 */
#if defined(__ENABLE_DIGICERT_TLS13__)
                        if (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion)
                        {
#if defined(__ENABLE_DIGICERT_TLS13_PSK__)
                            /* Calculate the master_resumption_secret */
                            if (OK > (status = SSLSOCK_pskCalcResumptionMasterSecret(pSSLSock,
                                                pSSLSock->pHandshakeCipherSuite->pPRFHashAlgo)))
                            {
                                break;
                            }
#endif
                            pSSLSock->ownSeqnum = 0;
                            pSSLSock->ownSeqnumHigh = 0x30000;
                        }
#endif
                        
                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveUntilResume3;
                        /* FALL-THROUGH */
                    }
                    case kSslReceiveUntilResume3:
                    {
                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslOpenState;
                        SSL_OPEN_STATE(pSSLSock) = kSslSecureSessionEstablished;
                        DTLS_TIMER_STATE(pSSLSock) = kDtlsFinished;

                        /* reset handshake message sequence number */
                        pSSLSock->nextSendSeq = 0;
                        pSSLSock->nextRecvSeq = 0;
                        pSSLSock->msgBase     = pSSLSock->nextRecvSeq;

                        /* For DTLS 1.3, wait for ACK until invoking
                         * SSLSOCK_doOpenUpcalls
                         */
#ifdef __ENABLE_DIGICERT_TLS13__
                        if (DTLS13_MINORVERSION < pSSLSock->sslMinorVersion)
#endif
                        {
                            if (OK > (status = SSL_INTERNAL_setConnectionState(SSL_findConnectionInstance(pSSLSock), CONNECT_OPEN)))
                                goto exit;

                            status = SSLSOCK_doOpenUpcalls(pSSLSock);
                            if ( OK <= status )
                                status = pSSLSock->numBytesToSend;
                        }
                        break;
                    }
                    case kSslReceiveUntil:
                    {
#if defined(__ENABLE_DIGICERT_TLS13__)
                        if (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion)
                        {
                            status = SSLSOCK_setClientTrafficKeyMaterial(pSSLSock,
                                                pSSLSock->pClientHandshakeTrafficSecret);
                            if (OK != status)
                                goto exit;
                            status = sendFinished(pSSLSock);
                            pSSLSock->ownSeqnum = 0;
                            pSSLSock->ownSeqnumHigh = 0x30000;
                            SSL_HANDSHAKE_STATE(pSSLSock) = kSslOpenState;

                            DTLS_TIMER_STATE(pSSLSock) = kDtlsSending; /* we need to send finished */
                        }
                        else
#endif
                        {
                            SSL_HANDSHAKE_STATE(pSSLSock) = kSslOpenState;
                            SSL_OPEN_STATE(pSSLSock) = kSslSecureSessionEstablished;
                            DTLS_TIMER_STATE(pSSLSock) = kDtlsFinished;

                            /* reset handshake message sequence number */
                            pSSLSock->nextSendSeq = 0;
                            pSSLSock->nextRecvSeq = 0;
                            pSSLSock->msgBase     = pSSLSock->nextRecvSeq;

                            if (OK > (status = SSL_INTERNAL_setConnectionState(SSL_findConnectionInstance(pSSLSock), CONNECT_OPEN)))
                                goto exit;
                            
                            status = SSLSOCK_doOpenUpcalls(pSSLSock);
                            
                            if ( OK <= status )
                                status = pSSLSock->numBytesToSend;
                        }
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
            case kDtlsSending:
                /* application should loop around send and receive  */
                if (OK > (status = TIMER_queueTimer((void*)pSSLSock, pSSLSock->dtlsHandshakeTimer, pSSLSock->dtlsHandshakeTimeout/1000, 0)))
                    goto exit;
                DTLS_TIMER_STATE(pSSLSock) = kDtlsWaiting;
                break;


            case kDtlsWaiting:
            {
                /* called from receive */
                /* receive should already buffer out of order packet and defragment
                 * receive should also check timer and retransmitted flight
                 * it should change the timer state to kDtlsSending if appropriate
                 */

                /* received expected message */

                switch (SSL_HANDSHAKE_STATE(pSSLSock))
                {
#ifdef __ENABLE_DIGICERT_TLS13__
                    case kSslOpenState:
                    {
                        if (isWriter)
                            break;

                        /* reset handshake message sequence number */
                        pSSLSock->nextSendSeq = 0;
                        pSSLSock->nextRecvSeq = 0;
                        pSSLSock->msgBase     = pSSLSock->nextRecvSeq;

                        if (OK > (status = dtlsHandleClientHandshakeMessages(pSSLSock)))
                            goto exit;

                        DTLS_TIMER_STATE(pSSLSock) = kDtlsFinished;

                        break;
                    }
#endif
                    case kSslReceiveHelloState:
                    case kSslReceiveHelloInitState0:
                    {
                        DTLSHandshakeHeader* pSHSH = (DTLSHandshakeHeader *)pSSLSock->pReceiveBuffer;

                        if (isWriter)
                            break;

                        if (OK > (status = dtlsHandleClientHandshakeMessages(pSSLSock)))
                            goto exit;

#ifdef __ENABLE_DIGICERT_TLS13__
                        if (DTLS13_MINORVERSION == pSSLSock->sslMinorVersion)
                        {
                            if(!pSSLSock->helloRetryRequest)
                            {
                                if (SSL_CLIENT_HELLO == SSL_REMOTE_HANDSHAKE_STATE(pSSLSock) &&
                                    kSslReceiveHelloInitState0 == SSL_HANDSHAKE_STATE(pSSLSock))
                                {
                                    DTLS_TIMER_STATE(pSSLSock) = kDtlsPreparing;
                                    break;
                                }

                                if (SSL_FINISHED == SSL_REMOTE_HANDSHAKE_STATE(pSSLSock) && 
                                    kSslReceiveHelloState == SSL_HANDSHAKE_STATE(pSSLSock))
                                {
                                    DTLS_TIMER_STATE(pSSLSock) = kDtlsPreparing;
                                    break;
                                }

                                if ((kSslReceiveHelloInitState0 == SSL_HANDSHAKE_STATE(pSSLSock)) &&
                                    (SSL_SERVER_HELLO == pSHSH->handshakeType))
                                {
                                    SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloState;
                                }
                            }
                            else
                            {
                                if (SSL_HELLO_REQUEST== SSL_REMOTE_HANDSHAKE_STATE(pSSLSock))
                                {
                                    /* reset state so that the clientHello can be sent again */
                                    DTLS_TIMER_STATE(pSSLSock) = kDtlsPreparing; /* kDtlsSending; */
                                    SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloInitState; /* kSslReceiveHelloState; */
                                    break;
                                }
                            }

                            /* TODO do what on error case? */
                        }
                        else
#endif
                        {
                            if (SSL_SERVER_HELLO_VERIFY_REQUEST == SSL_REMOTE_HANDSHAKE_STATE(pSSLSock) &&
                                kSslReceiveHelloInitState0 == SSL_HANDSHAKE_STATE(pSSLSock))
                            {
                                /* SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloInitState0; */
                                DTLS_TIMER_STATE(pSSLSock) = kDtlsPreparing;
                                break;
                            }

                            if ((kSslReceiveHelloInitState0 == SSL_HANDSHAKE_STATE(pSSLSock)) &&
                                (SSL_SERVER_HELLO == pSHSH->handshakeType))
                            {
                                SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloState;
                            }
                        }

                        if (SSL_SERVER_HELLO_DONE != SSL_REMOTE_HANDSHAKE_STATE(pSSLSock))
                        {
                            break;
                        }
                        /* if we resume sessions the path is a bit different */
                        if (E_NoSessionResume != pSSLSock->sessionResume)
                        {
                            status = SSL_SOCK_generateKeyMaterial(pSSLSock, NULL, 0);

                            SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveUntilResume;
                            break;
                        }
                        else /* if (SSL_ASYNC_STATE_HELLO_COMPLETED == SSL_ASYNC_STATE(pSSLSock)) */
                        {
                            DTLS_TIMER_STATE(pSSLSock) = kDtlsPreparing;
                            break;
                        }
                    }
                    case kSslReceiveUntilResume:
                    {
                        if (isWriter)
                            break;

                        /* if we resume sessions the path is a bit different */
                        if (OK > (status = dtlsHandleClientHandshakeMessages(pSSLSock)))
                            goto exit;

                        if (SSL_FINISHED != SSL_REMOTE_HANDSHAKE_STATE(pSSLSock))
                        {
                            break;
                        }
                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveUntilResume1;
                        DTLS_TIMER_STATE(pSSLSock) = kDtlsPreparing;
                        break;
                    }

                    case kSslReceiveUntil:
                    {
                        if (isWriter)
                            break;

                        status = dtlsHandleClientHandshakeMessages(pSSLSock);
                        if ( OK > status )
                            goto exit;

                        if (SSL_FINISHED == SSL_REMOTE_HANDSHAKE_STATE(pSSLSock))
                        {
                            DTLS_TIMER_STATE(pSSLSock) = kDtlsPreparing;
                            break;
                        }

                        if ( OK <= status )
                            status = pSSLSock->numBytesToSend;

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
                switch (SSL_HANDSHAKE_STATE(pSSLSock))
                {
                    case kSslOpenState:
                    {
#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__) || defined(__ENABLE_DIGICERT_SSL_NEW_HANDSHAKE__))
                        sbyte4  doRehandshake       = FALSE;
                        sbyte4  doSessionResumption = FALSE;
#endif
                        DTLSHandshakeHeader* pSHSH = (DTLSHandshakeHeader *)pSSLSock->pReceiveBuffer;

                        if (!isWriter && pSHSH->handshakeType != SSL_HELLO_REQUEST)
                        {
                            /* NOTE: not server hello request. possible duplicated handshake packet. ignore such packet */
                            /* retransmit last client message, i.e. client Finished */
                            /* no need to set timer, because this is the last flight.
                             * this can happen for resuming a session. */

                            /* !!! name of this function is misleading; this is the timer callback that handles retransmission */
                            status = handshakeTimerCallbackFunc(pSSLSock, 0);

                            goto exit;
                        }


#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__))
                        /* Enable rehandshake flag */
                        pSSLSock->rehandshake = 1;

                        /* rehandshake support */
                        SSL_REMOTE_HANDSHAKE_STATE(pSSLSock) = SSL_BEGIN;
                        SSL_HANDSHAKE_STATE(pSSLSock) = kSslReceiveHelloInitState;
                        if (isWriter)
                        {
                            DTLS_TIMER_STATE(pSSLSock) = kDtlsPreparing;
                        } else
                        {
                            if (OK > (status = dtlsHandleClientHandshakeMessages(pSSLSock)))
                                goto exit;
                        }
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
                        DTLS_TIMER_STATE(pSSLSock) = kDtlsPreparing;
                        pSSLSock->isMutualAuthNegotiated = FALSE;

                        if (FALSE == doSessionResumption)
                        {
                            pSSLSock->roleSpecificInfo.client.sessionIdLen = 0;     /* prevent session resumption */
                        }

                        releaseRetransmissionBuffer(pSSLSock);
                        resetRetransmissionSessionInfo(pSSLSock);
#endif
                    } /* case kSslOpenState */
                    break;
                    default:
                    {
                        status = ERR_SSL_BAD_STATE;
                        break;
                    }
                } /* endswitch (SSL_HANDSHAKE_STATE(pSSLSock)) */
            } /* case kDtlsFinished */
            break;

            default:
                break;
        }
    } while (DTLS_TIMER_STATE(pSSLSock) == kDtlsPreparing ||
             DTLS_TIMER_STATE(pSSLSock) == kDtlsSending);
    
exit:
    return status;
}

#ifdef __ENABLE_DIGICERT_TLS13__
static MSTATUS
SSL_SOCK_clientPostHandshakeDTLS(SSLSocket* pSSLSock, PostHandshakeState *pState, intBoolean isWriter)
{
    MSTATUS status = OK;
    ubyte2 handshakeRecLen;
    sbyte4 handshakeType;
    ubyte* pSHSH = (ubyte*) pSSLSock->pReceiveBuffer;

    if (NULL == pState)
    {
        status = ERR_NULL_POINTER;
        goto exit;
    }

    handshakeRecLen = getMediumValue(((DTLSHandshakeHeader*)pSHSH)->handshakeSize);
    handshakeType = ((DTLSHandshakeHeader*)pSHSH)->handshakeType;

    /* NOTE: the following is a strange requirement. why wouldn't this routine accumulate sending buffer??? */
#if 1   /*!!!! this needs to happen by the caller */
    /* handle any data pending on a send */
    if ((NULL != pSSLSock->pOutputBuffer) &&
        (!(SSL_FLAG_ENABLE_SEND_BUFFER & pSSLSock->runtimeFlags)))
    {
        goto exit;
    }
#endif

    do
    {
        switch (pState->state)
        {
            case kDtlsPreparing:
            { 
                switch(handshakeType)
                {
                    case SSL_KEY_UPDATE:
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

                        break;
                    }

#if defined(__ENABLE_DIGICERT_TLS13_PSK__)
                    case SSL_NEW_SESSION_TICKET:
                    {
                        status = sendACK(pSSLSock, pState->pRecvRecords, pState->recvRecordsLen);
                        (void) freeStateRecvRecords(pState);
                        if (OK != status)
                            goto exit;

                        break;
                    }
#endif
                    case SSL_CERTIFICATE_REQUEST:
                    {
                        if (OK > (status = SSL_CLIENT_sendClientResponseBlock(pSSLSock)))
                            goto exit;

                        status = sendFinished(pSSLSock);
                        if (OK > status)
                            goto exit;

                        TIMER_unTimer((void *)pSSLSock, pSSLSock->postHandshakeState[kCertificateRequest].msgTimer);
                        pSSLSock->postHandshakeState[kCertificateRequest].msgTimeout = 2000;
                        TIMER_queueTimer((void*)pSSLSock, pSSLSock->postHandshakeState[kCertificateRequest].msgTimer,
                            pSSLSock->postHandshakeState[kCertificateRequest].msgTimeout/1000, 0);
                        break;
                    }
                    default:
                        status = ERR_SSL_PROTOCOL;
                        goto exit;
                }
                pState->state = kDtlsSending;
                break;
            }
            case kDtlsSending:
            {
                /* application should loop around send and receive  */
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

                        break;
                    }
#if defined(__ENABLE_DIGICERT_TLS13_PSK__)
                    case SSL_NEW_SESSION_TICKET:
                    {
                        /* New session ticket only allowed once client has sent
                        * finished message */
                        if (FALSE == pSSLSock->sentFinished)
                        {
                            status = ERR_SSL_PROTOCOL;
                            goto exit;
                        }

                        status = processNewSessionTicket(pSSLSock, (ubyte*) pSSLSock->pReceiveBuffer, handshakeRecLen);
                        if (OK != status)
                            goto exit;

                        break;
                    }
#endif
                    case SSL_CERTIFICATE_REQUEST:
                    {
                        /* if we have not enabled post handshake authentication or if client
                         * didn't send extension, we send fatal alert.
                         * TODO: is it fatal error if we didn't enable post handshake end received? */
                        if (!(pSSLSock->runtimeFlags & SSL_FLAG_ENABLE_POST_HANDSHAKE_AUTH) ||
                            (0 == pSSLSock->postHandshakeAuth))
                        {
                            status = ERR_SSL_FATAL_ALERT;
#ifdef __ENABLE_DIGICERT_SSL_ALERTS__
                            SSLSOCK_sendAlert(pSSLSock, TRUE, SSL_ALERT_UNEXPECTED_MESSAGE, SSLALERTLEVEL_FATAL);
#endif
                            goto exit;
                        }

                        if (SSL_FINISHED == SSL_REMOTE_HANDSHAKE_STATE(pSSLSock))
                        {
                            pSSLSock->generateEmptyCert = TRUE; /* TODO: what does this do? */
                            pSSLSock->postHandshakeMessages |= (1 << CERTIFICATE_REQUEST);

                            if ((SSL_NO_MUTUAL_AUTH_BIT != (pSSLSock->pHandshakeCipherSuite->pKeyExAuthAlgo->flags & SSL_NO_MUTUAL_AUTH_BIT)) &&
                                    (SSL_FLAG_NO_MUTUAL_AUTH_REPLY != (pSSLSock->runtimeFlags & SSL_FLAG_NO_MUTUAL_AUTH_REPLY)))
                            {
                                status = processCertificateRequest3(pSSLSock, (ubyte *) pSSLSock->pReceiveBuffer, handshakeRecLen);
                                if (OK != status)
                                    goto exit;
                            }

                            addToHandshakeHash(pSSLSock,
                                    (ubyte *)pSHSH,
                                    handshakeRecLen + sizeof(DTLSHandshakeHeader));
                        }
                        break;
                    }
                    default:
                        status = ERR_SSL_PROTOCOL;
                        goto exit;
                }

                pState->state = kDtlsPreparing;
                break;
            }
            case kDtlsFinished:
            {
                /* reset state to wait for next message */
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
    return status;
}
#endif

#endif /* #if (defined(__ENABLE_DIGICERT_DTLS_CLIENT__)) */

#endif
