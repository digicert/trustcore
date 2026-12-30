/*
 * dtls.c
 *
 * DTLS Developer API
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


/**
@file       dtls.c
@brief      NanoDTLS developer API.
@details    This file contains functions used by NanoDTLS servers and clients.

@since 3.06
@version 5.1.1 and later

@flags
Whether the following flags are defined determines which additional header files are included:
+ \c \__DEBUG_SSL_TIMER__
+ \c \__ENABLE_ALL_DEBUGGING__

@filedoc    dtls.c
*/

#include "../common/moptions.h"

#if (defined(__ENABLE_DIGICERT_DTLS_SERVER__) || defined(__ENABLE_DIGICERT_DTLS_CLIENT__))

#include "../common/mdefs.h"
#include "../common/mtypes.h"
#include "../common/mocana.h"
#include "../crypto/hw_accel.h"
#include "../common/merrors.h"
#include "../crypto/secmod.h"
#include "../common/mstdlib.h"
#include "../common/mrtos.h"
#include "../common/mtcp.h"
#include "../common/random.h"
#include "../common/vlong.h"
#include "../common/debug_console.h"
#include "../common/sizedbuffer.h"
#include "../common/mem_pool.h"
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
#include "../crypto/dh.h"
#include "../crypto/ca_mgmt.h"
#include "../crypto/cert_store.h"
#include "../harness/harness.h"
#include "../ssl/ssl.h"
#include "../ssl/ssl_priv.h"
#include "../dtls/dtls.h"
#if (defined(__ENABLE_DIGICERT_DTLS_SRTP__))
#include "../dtls/dtls_srtp.h"
#endif
#include "../ssl/sslsock.h"
#include "../common/timer.h"

#if (defined(__DEBUG_SSL_TIMER__) || defined(__ENABLE_ALL_DEBUGGING__))
#include <stdio.h>
#endif

#if (defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__))
static RTOS_MUTEX  m_mutexTable[DTLS_MAX_MUTEX];
#endif

/*------------------------------------------------------------------*/
#if defined(__ENABLE_DIGICERT_DTLS_SERVER__) && defined(__ENABLE_DIGICERT_TLS13__)
/* defined in dtls_server.inc, used to initialize linked list used
 * to store client hello messages */
MSTATUS initCookieListDtls13();

/* defined in dtls_server.inc, used to free the linked list used
 * to store client hello messages. */
void freeCookieListDtls13();
#endif

#if (defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__))
#define DTLS_LOCK(s, ci)   if (OK > (s = RTOS_mutexWait(m_mutexTable[(ci&0xffff)%DTLS_MAX_MUTEX]))) goto exit
#define DTLS_UNLOCK(s, ci) s = RTOS_mutexRelease(m_mutexTable[(ci&0xffff)%DTLS_MAX_MUTEX])
#else
#define DTLS_LOCK(s, ci)
#define DTLS_UNLOCK(s, ci)
#endif

/*------------------------------------------------------------------*/

/**
 * @dontinclude
 * @internal
 *
 * Doc Note: This function is for Mocana internal code use only, and
 * should not be included in the API documentation.
 */
MOC_EXTERN sbyte4 DTLS_removeConnectTimedWait(MOC_IP_ADDRESS srcAddr, ubyte2 srcPort, MOC_IP_ADDRESS peerAddr, ubyte2 peerPort);


/**
 * @dontinclude
 * @internal
 *
 * Doc Note: This function is for Mocana internal code use only, and
 * should not be included in the API documentation.
 */
MOC_EXTERN sbyte4  DTLS_getSessionInfo(sbyte4 connectionInstance, ubyte* sessionIdLen, ubyte sessionId[SSL_MAXSESSIONIDSIZE], ubyte masterSecret[SSL_MASTERSECRETSIZE]);

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__) || defined(__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__)
extern sbyte4
DTLS_getRecvBuffer(sbyte4 connectionInstance, ubyte **data, ubyte4 *len, ubyte4 *pRetProtocol)
{
    MSTATUS status  = OK;
#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    MSTATUS status1 = OK;

    DTLS_LOCK(status1, connectionInstance);
#endif

    status = SSL_ASYNC_getRecvBuffer(connectionInstance, data, len, pRetProtocol);

#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    DTLS_UNLOCK(status1, connectionInstance);

exit:
    if (OK > status1)
        status = status1;
#endif

    return (sbyte4)status;
}
#endif

/*------------------------------------------------------------------*/

#if (defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__) || defined(__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__))
extern sbyte4
DTLS_getSendBuffer(sbyte4 connectionInstance, ubyte *data, ubyte4 *len)
{
    MSTATUS status  = OK;
#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    MSTATUS status1 = OK;

    DTLS_LOCK(status1, connectionInstance);
#endif

    status = SSL_ASYNC_getSendBuffer(connectionInstance, data, len);

#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    DTLS_UNLOCK(status1, connectionInstance);

exit:
    if (OK > status1)
        status = status1;
#endif

    return (sbyte4)status;
} /* DTLS_getSendBuffer */
#endif

/*------------------------------------------------------------------*/

extern sbyte4
DTLS_shutdown(void)
{
#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    ubyte4 i;
#endif

    /* free linked list used to maintain client messages */
#if defined(__ENABLE_DIGICERT_DTLS_SERVER__) && defined(__ENABLE_DIGICERT_TLS13__)
    freeCookieListDtls13();
#endif
    /* un init DTLS handshake timer */
    TIMER_deInitTimer();
    SSL_shutdownStack();

#if (defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__))
    for (i = 0; i < DTLS_MAX_MUTEX; i++)
    {
        RTOS_mutexFree(&m_mutexTable[i]);
    }
#endif

    return (sbyte4)OK;
}

/*------------------------------------------------------------------*/

extern sbyte4
DTLS_releaseTables(void)
{
    return SSL_releaseTables();
}

/*------------------------------------------------------------------*/

extern sbyte4
DTLS_getCookie(sbyte4 connectionInstance, void* *pCookie)
{
    return SSL_getCookie(connectionInstance, pCookie);
}

/*------------------------------------------------------------------*/

extern sbyte4
DTLS_setCookie(sbyte4 connectionInstance, void* cookie)
{
    return SSL_setCookie(connectionInstance, cookie);
}

/*------------------------------------------------------------------*/

extern sslSettings *
DTLS_dtlsSettings(void)
{
    return SSL_sslSettings();
}

/*------------------------------------------------------------------*/

extern sbyte4
DTLS_getSessionInfo(sbyte4 connectionInstance, ubyte* sessionIdLen,
                         ubyte sessionId[SSL_MAXSESSIONIDSIZE],
                         ubyte masterSecret[SSL_MASTERSECRETSIZE])
{
    return SSL_getSessionInfo(connectionInstance, sessionIdLen, sessionId, masterSecret);
}


/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_DTLS_CLIENT__
extern sbyte4
DTLS_getClientSessionInfo(sbyte4 connectionInstance, ubyte* sessionIdLen,
                         ubyte sessionId[SSL_MAXSESSIONIDSIZE],
                         ubyte masterSecret[SSL_MASTERSECRETSIZE])
{
    return SSL_getClientSessionInfo(connectionInstance, sessionIdLen, sessionId, masterSecret);

} /* DTLS_getClientSessionInfo */
#endif /* __ENABLE_DIGICERT_DTLS_CLIENT__ */

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_MULTIPLE_COMMON_NAMES__) && \
    defined(__ENABLE_DIGICERT_SSL_CLIENT__)
extern sbyte4
DTLS_setDNSNames( sbyte4 connectionInstance, const CNMatchInfo* cnMatchInfos)
{
    return SSL_setDNSNames(connectionInstance, cnMatchInfos);

} /* DTLS_setDNSNames */

#endif  /* defined(__ENABLE_DIGICERT_MULTIPLE_COMMON_NAMES__) && \
    defined(__ENABLE_DIGICERT_DTLS_CLIENT__) */

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_DTLS_SERVER__)
extern sbyte4
DTLS_getConnectionInstance(MOC_IP_ADDRESS srcAddr, ubyte2 srcPort, MOC_IP_ADDRESS peerAddr, ubyte2 peerPort)
{
    return SSL_getConnectionInstance(srcAddr, srcPort, peerAddr, peerPort);
}

/*------------------------------------------------------------------*/

extern sbyte4
DTLS_removeConnectTimedWait(MOC_IP_ADDRESS srcAddr, ubyte2 srcPort, MOC_IP_ADDRESS peerAddr, ubyte2 peerPort)
{
    return SSL_removeConnectTimedWait(srcAddr, srcPort, peerAddr, peerPort);
}

/*------------------------------------------------------------------*/

extern sbyte4
DTLS_getNextConnectionInstance(ubyte4 *pCookie, sbyte4 *pConnectionInstance, const peerDescr **ppRetPeerDescr)
{
    return SSL_getNextConnectionInstance(pCookie, pConnectionInstance, ppRetPeerDescr);

}
#endif

/*------------------------------------------------------------------*/

extern sbyte4
DTLS_getPeerDescr(sbyte4 connectionInstance, const peerDescr **ppRetPeerDescr)
{
    return SSL_getPeerDescr(connectionInstance, ppRetPeerDescr);
}

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__) || defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__)
extern sbyte4
DTLS_init(sbyte4 numServerConnections, sbyte4 numClientConnections)
{
    MSTATUS status;
#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    ubyte4 i;
#endif

    /* Register the shutdown handler */
    if(NULL == g_sslShutdownHandler)
    {
        g_sslShutdownHandler = DTLS_shutdown;
    }


#if (defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__))
    DIGI_MEMSET((ubyte *)&m_mutexTable, 0x00, DTLS_MAX_MUTEX * sizeof(RTOS_MUTEX));

    for (i = 0; i < DTLS_MAX_MUTEX; i++)
    {
        if (status = (RTOS_mutexCreate(&m_mutexTable[i], SSL_CACHE_MUTEX, DTLS_MAX_MUTEX)))
            goto exit;
    }
#endif

    /* initialize the DTLS handshake timer */
    if (OK > (status = TIMER_initTimer()))
    	goto exit;

    if (OK > (status = SSL_ASYNC_init(numServerConnections, numClientConnections)))
        goto exit;

#if defined(__ENABLE_DIGICERT_DTLS_SERVER__) && defined(__ENABLE_DIGICERT_TLS13__)
    /* hold data structure for handling cookies for DTLS 1.3 */
    if (OK > (status = initCookieListDtls13()))
        goto exit;
#endif

exit:
    return (sbyte4)status;
}
#endif


/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__) || defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__)
#if defined(__ENABLE_DIGICERT_SSL_CUSTOM_RNG__)
extern sbyte4
DTLS_initEx(sbyte4 numServerConnections, sbyte4 numClientConnections,
            RNGFun rngFun, void* rngArg)
{
    MSTATUS status;
#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    ubyte4 i;
#endif

#if (defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__))
    DIGI_MEMSET((ubyte *)&m_mutexTable, 0x00, DTLS_MAX_MUTEX * sizeof(RTOS_MUTEX));

    for (i = 0; i < DTLS_MAX_MUTEX; i++)
    {
        if (status = (RTOS_mutexCreate(&m_mutexTable[i], SSL_CACHE_MUTEX, DTLS_MAX_MUTEX)))
            goto exit;
    }
#endif

    /* initialize the DTLS handshake timer */
    if (OK > (status = TIMER_initTimer()))
    	goto exit;

    if (OK > (status = SSL_ASYNC_initEx(numServerConnections, numClientConnections,
                                        rngFun, rngArg)))
        goto exit;

    if ((NULL == g_sslShutdownHandler) || (SSL_shutdownStack == g_sslShutdownHandler))
        g_sslShutdownHandler = DTLS_shutdown;

#if defined(__ENABLE_DIGICERT_DTLS_SERVER__) && defined(__ENABLE_DIGICERT_TLS13__)
    if (OK > (status = initCookieListDtls13()))
        goto exit;
#endif
exit:
    return (sbyte4)status;
}
#endif
#endif

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__) || defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__)
#if defined(__ENABLE_DIGICERT_SSL_ASYNC_API_EXTENSIONS__)
extern sbyte4
DTLS_recvMessage(sbyte4 connectionInstance, ubyte *pBytesReceived, ubyte4 numBytesReceived,
                       ubyte **ppRetBytesReceived, ubyte4 *pRetNumRxBytesRemaining)
{
    MSTATUS status  = OK;
#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    MSTATUS status1 = OK;

    DTLS_LOCK(status1, connectionInstance);
#endif

    status = SSL_ASYNC_recvMessage2(connectionInstance, pBytesReceived, numBytesReceived,
                                    ppRetBytesReceived, pRetNumRxBytesRemaining);

#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    DTLS_UNLOCK(status1, connectionInstance);

exit:
    if (OK > status1)
        status = status1;
#endif

    return (sbyte4)status;
} /* DTLS_recvMessage */
#endif
#endif


/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__) || defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__)
extern sbyte4
DTLS_sendMessage(sbyte4 connectionInstance, sbyte *pBuffer, sbyte4 bufferSize, sbyte4 *pBytesSent)
{
    MSTATUS status  = OK;
#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    MSTATUS status1 = OK;

    DTLS_LOCK(status1, connectionInstance);
#endif

    status = SSL_ASYNC_sendMessage(connectionInstance, pBuffer, bufferSize, pBytesSent);

#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    DTLS_UNLOCK(status1, connectionInstance);

exit:
    if (OK > status1)
        status = status1;
#endif

    return (sbyte4)status;
}
#endif

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__) || defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__)
extern sbyte4
DTLS_closeConnection(sbyte4 connectionInstance)
{
    MSTATUS status  = OK;
#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    MSTATUS status1 = OK;

    /* DTLS_LOCK macro has a goto exit */
    DTLS_LOCK(status1, connectionInstance);
#endif

    status = SSL_ASYNC_closeConnection(connectionInstance);

#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    DTLS_UNLOCK(status1, connectionInstance);

exit:
    if (OK > status1)
        status = status1;
#endif

    return (sbyte4)status;
}
#endif


/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__
extern sbyte4
DTLS_acceptConnection(peerDescr *pPeerDescr,
                      struct certStore* pCertStore)
{
    return SSL_acceptConnectionCommon(TRUE, 0, pPeerDescr,
                                      pCertStore, SSL_INT_FLAG_ASYNC_MODE);
}
#endif /* __ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__ */

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__
extern sbyte4
DTLS_verifyClientHelloCookie(MOC_IP_ADDRESS peerAddr, ubyte *pReceived, ubyte4 length,
                             ubyte *pToSend, ubyte4 *pToSendLen)
{
    return verifyClientHelloCookie(peerAddr, pReceived, length, pToSend, pToSendLen);
}
#endif /* __ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__ */

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__
extern sbyte4
DTLS_connect(peerDescr *pPeerDescr, ubyte sessionIdLen, ubyte * sessionId,
             ubyte * masterSecret, const sbyte* dnsName, certStorePtr pCertStore)
{
    return SSL_ASYNC_connectCommon(TRUE, 0, pPeerDescr,
                                   sessionIdLen, sessionId, masterSecret,
                                   dnsName, pCertStore);
} /* DTLS_connect */
#endif

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__
extern sbyte4
DTLS_start(sbyte4 connectionInstance)
{
    return SSL_ASYNC_start(connectionInstance);
} /* DTLS_start */
#endif

/*------------------------------------------------------------------*/

#ifndef __DISABLE_SSL_IS_SESSION_API__
extern sbyte4
DTLS_isSessionDTLS(sbyte4 connectionInstance)
{
    return SSL_isSessionSSL(connectionInstance);
}
#endif /* __DISABLE_SSL_IS_SESSION_API__ */

/*------------------------------------------------------------------*/

#ifndef __DISABLE_SSL_SESSION_FLAGS_API__
extern sbyte4
DTLS_getSessionFlags(sbyte4 connectionInstance, ubyte4 *pRetFlagsDTLS)
{
    return SSL_getSessionFlags(connectionInstance, pRetFlagsDTLS);
}
#endif /* __DISABLE_SSL_SESSION_FLAGS_API__ */

/*------------------------------------------------------------------*/

#ifndef __DISABLE_SSL_SESSION_FLAGS_API__
extern sbyte4
DTLS_setSessionFlags(sbyte4 connectionInstance, ubyte4 flagsDTLS)
{
    return SSL_setSessionFlags(connectionInstance, flagsDTLS);
}
#endif /* __DISABLE_SSL_SESSION_FLAGS_API__ */

/*------------------------------------------------------------------*/

extern sbyte4
DTLS_getSessionStatus(sbyte4 connectionInstance, ubyte4 *pRetStatusDTLS)
{
    return SSL_getSessionStatus(connectionInstance, pRetStatusDTLS);
}

/*------------------------------------------------------------------*/

#ifndef __DISABLE_SSL_IOCTL_API__
extern sbyte4
DTLS_ioctl(sbyte4 connectionInstance, ubyte4 setting, void *value)
{
    return SSL_ioctl(connectionInstance, setting, value);
}
#endif

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_SSL_ALERTS__
extern sbyte4
DTLS_lookupAlert(sbyte4 connectionInstance, sbyte4 lookupError, sbyte4 *pRetAlertId, sbyte4 *pAlertClass)
{
    return SSL_lookupAlert(connectionInstance, lookupError, pRetAlertId, pAlertClass);
}
#endif

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_SSL_ALERTS__
extern sbyte4
DTLS_sendAlert(sbyte4 connectionInstance, sbyte4 alertId, sbyte4 alertClass)
{
    MSTATUS status  = OK;
#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    MSTATUS status1 = OK;

    /* This macro has goto exit */
    DTLS_LOCK(status1, connectionInstance);
#endif

    status = SSL_sendAlert(connectionInstance, alertId, alertClass);

#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    DTLS_UNLOCK(status1, connectionInstance);

exit:
    if (OK > status1)
        status = status1;
#endif

    return (sbyte4)status;
}
#endif

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_SSL_CIPHER_SUITES_SELECT__
extern sbyte4
DTLS_enableCiphers(sbyte4 connectionInstance, ubyte2 *pCipherSuiteList, ubyte4 listLength)
{
    return SSL_enableCiphers(connectionInstance, pCipherSuiteList, listLength);
} /* DTLS_enableCiphers */
#endif /* __ENABLE_DIGICERT_SSL_CIPHER_SUITES_SELECT__ */

/*------------------------------------------------------------------*/
#ifdef __ENABLE_DIGICERT_SSL_CIPHER_SUITES_SELECT__
#if (defined( __ENABLE_DIGICERT_SSL_ECDH_SUPPORT__)   || \
        defined(__ENABLE_DIGICERT_SSL_ECDHE_SUPPORT__)|| \
        defined(__ENABLE_DIGICERT_SSL_ECDH_ANON_SUPPORT__) )
extern sbyte4
DTLS_enableECCCurves(sbyte4 connectionInstance, enum tlsExtNamedCurves* pECCCurvesList, ubyte4 listLength)
{
    return SSL_enableECCCurves(connectionInstance, pECCCurvesList, listLength);
}
#endif
#endif /* __ENABLE_DIGICERT_SSL_CIPHER_SUITES_SELECT__ */

/*------------------------------------------------------------------*/

extern sbyte4
DTLS_getCipherInfo( sbyte4 connectionInstance, ubyte2* pCipherId,
                  ubyte4* pPeerEcCurves)
{
    return SSL_getCipherInfo(connectionInstance, pCipherId, pPeerEcCurves);
} /* DTLS_getCipherInfo */

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_DTLS_CLIENT__)
extern sbyte4
DTLS_setServerNameIndication(sbyte4 connectionInstance, const char* serverName)
{
    return SSL_setServerNameIndication(connectionInstance, serverName);

} /* DTLS_setServerNameIndication */
#endif /* __ENABLE_DIGICERT_DTLS_CLIENT__ */

/*------------------------------------------------------------------*/

#if (defined( __ENABLE_DIGICERT_SSL_ECDH_SUPPORT__) || \
    defined(__ENABLE_DIGICERT_SSL_ECDHE_SUPPORT__) ||  \
    defined(__ENABLE_DIGICERT_SSL_ECDH_ANON_SUPPORT__) )
ubyte2 DTLS_getNamedCurveOfCurveId( ubyte4 curveId)
{
    return SSL_getNamedCurveOfCurveId(curveId);
}
#endif

/*------------------------------------------------------------------*/

#if (defined( __ENABLE_DIGICERT_SSL_ECDH_SUPPORT__) || \
     defined(__ENABLE_DIGICERT_SSL_ECDHE_SUPPORT__) || \
     defined(__ENABLE_DIGICERT_SSL_ECDH_ANON_SUPPORT__))
ubyte4 DTLS_getCurveIdOfNamedCurve( ubyte2 namedCurve)
{
    return SSL_getCurveIdOfNamedCurve(namedCurve);
}
#endif

/*------------------------------------------------------------------*/

#if (defined(__ENABLE_DIGICERT_SSL_REHANDSHAKE__))
extern sbyte4
DTLS_initiateRehandshake(sbyte4 connectionInstance)
{
    MSTATUS status  = OK;
#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    MSTATUS status1 = OK;

    DTLS_LOCK(status1, connectionInstance);
#endif

    status = SSL_initiateRehandshake(connectionInstance);

#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    DTLS_UNLOCK(status1, connectionInstance);

exit:
    if (OK > status1)
        status = status1;
#endif

    return (sbyte4)status;
} /* DTLS_initiateRehandshake */
#endif /* (defined( __ENABLE_DIGICERT_SSL_REHANDSHAKE__)) */

/*------------------------------------------------------------------*/

extern sbyte4  DTLS_checkHandshakeTimer(sbyte4 connectionInstance)
{
    MSTATUS status  = OK;
#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    MSTATUS status1 = OK;

    DTLS_LOCK(status1, connectionInstance);
#endif

    status = SSL_checkHandshakeTimer(connectionInstance);

#if defined(__ENABLE_DIGICERT_DTLS_LOCK_TABLE__)
    DTLS_UNLOCK(status1, connectionInstance);

exit:
    if (OK > status1)
        status = status1;
#endif

    return (sbyte4)status;
}

/*------------------------------------------------------------------*/

#if defined(__ENABLE_DIGICERT_TLS13__)
#if defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__) && defined(__ENABLE_DIGICERT_SSL_SERVER__)
MOC_EXTERN MSTATUS
DTLS_sendPosthandshakeAuthCertificateRequest(sbyte4 connectionInstance)
{
    return SSL_sendPosthandshakeAuthCertificateRequest(connectionInstance);
}
#endif

/*------------------------------------------------------------------*/

extern MSTATUS DTLS_sendKeyUpdateRequest(sbyte4 connectionInstance, ubyte updateRequest)
{
    return SSL_sendKeyUpdateRequest(connectionInstance, updateRequest);
}

/*------------------------------------------------------------------*/

#if (defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__))

#ifdef __ENABLE_DIGICERT_DTLS_SERVER__
MOC_EXTERN sbyte4 DTLS_setRecvEarlyDataSize(sbyte4 connectionInstance,
                                            sbyte4 recvEarlyDataSize)
{
    return SSL_setRecvEarlyDataSize(connectionInstance, recvEarlyDataSize);
}

/*------------------------------------------------------------------*/

MOC_EXTERN sbyte4 DTLS_setMaxEarlyDataSize(sbyte4 connectionInstance,
                                           sbyte4 earlyDataSize)
{
    return SSL_setMaxEarlyDataSize(connectionInstance, earlyDataSize);
}
#endif /* __ENABLE_DIGICERT_DTLS_SERVER__ */

/*------------------------------------------------------------------*/

#ifdef __ENABLE_DIGICERT_DTLS_CLIENT__
MOC_EXTERN sbyte4 DTLS_setEarlyData(sbyte4 connectionInstance, 
                                    ubyte* pEarlyData, ubyte4 earlyDataSize)
{
    return SSL_setEarlyData(connectionInstance, pEarlyData, earlyDataSize);
}
#endif

MOC_EXTERN sbyte4 DTLS_setReceiveApplicationDataCallback(
    sbyte4 (*funcPtrTLS13ApplicationDataCallback)(sbyte4 connectionInstance,
                                                  ubyte *pData, ubyte4 dataLen,
                                                  dataState state))
{
    return SSL_setReceiveApplicationDataCallback(funcPtrTLS13ApplicationDataCallback);
}
#endif
#endif /* __ENABLE_DIGICERT_TLS13__ */

/*------------------------------------------------------------------*/

#if (defined (__ENABLE_DIGICERT_DTLS_SRTP__) && defined (__ENABLE_DIGICERT_SRTP_PROFILES_SELECT__))
extern sbyte4
DTLS_enableSrtpProfiles(sbyte4 connectionInstance, ubyte2 *pSrtpProfileList, ubyte4 listLength)
{
    return SSL_enableSrtpProfiles(connectionInstance, pSrtpProfileList, listLength);
}
#endif

/*------------------------------------------------------------------*/

#endif /* (defined(__ENABLE_DIGICERT_DTLS_SERVER__) || defined(__ENABLE_DIGICERT_DTLS_CLIENT__)) */
