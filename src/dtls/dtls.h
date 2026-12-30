/*
 * dtls.h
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
@file       dtls.h
@brief      NanoDTLS developer API header.
@details    This file contains functions used by NanoDTLS servers and clients.

@since 3.06
@version 5.1.1 and later

@flags
Whether the following flags are defined determines which function declarations
and callbacks are enabled:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__
+ \c \__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__
+ \c \__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__
+ \c \__ENABLE_DIGICERT_MULTIPLE_COMMON_NAMES__
+ \c \__ENABLE_DIGICERT_SSL_CUSTOM_RNG__
+ \c \__ENABLE_DIGICERT_SSL_ALERTS__
+ \c \__ENABLE_DIGICERT_SSL_CIPHER_SUITES_SELECT__
+ \c \__ENABLE_DIGICERT_SSL_ECDH_SUPPORT__
+ \c \__ENABLE_DIGICERT_SSL_ECDHE_SUPPORT__
+ \c \__ENABLE_DIGICERT_SSL_ECDH_ANON_SUPPORT__
+ \c \__ENABLE_DIGICERT_SSL_REHANDSHAKE__
+ \c \__ENABLE_DIGICERT_DTLS_SRTP__
+ \c \__ENABLE_DIGICERT_SRTP_PROFILES_SELECT__
+ \c \__DISABLE_SSL_IS_SESSION_API__
+ \c \__DISABLE_SSL_SESSION_FLAGS_API__
+ \c \__DISABLE_SSL_IOCTL_API__

@filedoc    dtls.h
*/
#ifndef __DTLS_H__
#define __DTLS_H__

#if defined(__ENABLE_DIGICERT_DTLS_SERVER__) || defined(__ENABLE_DIGICERT_DTLS_CLIENT__)

#ifdef __cplusplus
extern "C" {
#endif

/*------------------------------------------------------------------*/

#ifndef DTLS_MAX_MUTEX
#define DTLS_MAX_MUTEX                      (10)
#endif

#ifndef TIMEOUT_DTLS_HELLO_VERIFY_COOKIE
#define TIMEOUT_DTLS_HELLO_VERIFY_COOKIE    (10000)  /* 10 seconds */
#endif

struct certStore;

/* common */
/**
@brief      Get a pointer to current context's configuration settings.

@details    This function returns a pointer to NanoSSL and NanoDTLS
            settings that can be dynamically adjusted during initialization
            or runtime.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@return     Pointer to NanoDTLS %client/server settings that can be
            dynamically adjusted during initialization or runtime.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN struct  sslSettings* DTLS_dtlsSettings(void);

/** 
@brief      Clean up memory and mutexes and shut down the NanoDTLS stack.

@details    This function performs memory and mutex cleanup and shuts down
            the NanoDTLS stack. In rare instances, for example changing the port
            number to which an embedded device listens, you many need to
            completely stop the NanoDTLS %client/server and all its resources.
            However, in most circumstances this is unnecessary because the NanoDTLS %client/server is threadless.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark This function is applicable to clients and servers.

@code
sbyte4 status = 0;

status = DTLS_shutdown();
@endcode

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_shutdown(void);

/**
@brief      Release memory used by internal NanoDTLS memory tables.

@details    This function releases the NanoDTLS client's or Server's internal
            memory tables. It should only be called after a call to
            DTLS_shutdown(). To resume communication with a device after
            calling this function, you must create a new connection and
            register encryption keys and an X.509 certificate.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark This function is applicable to clients and servers.

@code
sbyte4 status;

status = DTLS_releaseTables();
@endcode

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_releaseTables(void);

/**
@brief      Get custom information for a connection instance.

@details    This function retrieves custom information stored in the
            connection instance's context. Your application should not call
            this function until after calls to DTLS_setCookie().

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param pCookie              On return, pointer to the cookie containing the
                            context's custom information.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_getCookie(sbyte4 connectionInstance, void** pCookie);

/** 
@brief      Store custom information for a connection instance.

@details    This function stores information about the context connection.
            Your application should not call this function until after
            calling DTLS_connect().

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect.
@param cookie               Custom information (cookie data) to store.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@code
mySessionInfo *mySession = malloc(sizeof(mySessionInfo));

DTLS_setCookie(connectionInstance, (int)(&mySession));
@endcode

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_setCookie(sbyte4 connectionInstance, void* cookie);

/**
@brief      Get a NanoDTLS connection descriptor.

@details    This function gets a NanoDTLS connection descriptor.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param ppRetPeerDescr       On return, pointer to NanoDTLS connection descriptor
                            returned by a call to \c accept().

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_getPeerDescr(sbyte4 connectionInstance, const peerDescr **ppRetPeerDescr);

/** 
@brief      Determine whether a connection instance represents a DTLS %server,
            a DTLS %client, or an unrecognized connection (for example, SSH).

@details    This function determines whether a given connection instance
            represents a DTLS %server, a DTLS %client, or an unrecognized
            connection (for example, SSH). The returned value will be one of
            the following:

            - 0&mdash;Indicates a DTLS %server connection
            - 1&mdash;Indicates a DTLS %client connection
            - Negative number&mdash;Indicates an unknown connection type

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

Additionally, the following flag must \b not be defined:
+ \c \__DISABLE_SSL_IS_SESSION_API__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect.

@return     0 if the connection instance is an SSL/TLS %server; 1 if an
            SSL/TLS %client; negative number if an unrecognized connection.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_isSessionDTLS(sbyte4 connectionInstance);

/**
@brief      Get a connection's context (its flags).

@details    This function returns a connection's context&mdash;its flags. Your
            application can call this function anytime after it calls
            DTLS_connect().

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

Additionally, the following flag must \b not be defined:
+ \c \__DISABLE_SSL_SESSION_FLAGS_API__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param pRetFlagsDTLS        Pointer to the connection's flags, which have been
                            set by DTLS_setSessionFlags().

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_getSessionFlags(sbyte4 connectionInstance, ubyte4 *pRetFlagsSSL);

/**
@brief      Get a connection's status.

@details    This function returns a connection's status: \c 
            SSL_CONNECTION_OPEN or \c SSL_CONNECTION_NEGOTIATE.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param pRetStatusDTLS       On successful return, session's current status:
                            \c SSL_CONNECTION_OPEN or \c
                            SSL_CONNECTION_NEGOTIATE.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_getSessionStatus(sbyte4 connectionInstance, ubyte4 *pRetStatusSSL);

/** 
@brief      Store a connection's context (its flags).

@details    This function stores a connection's context&mdash;its flags. Your
            application can call this function anytime after it calls
            DTLS_connect().

            The context flags are specified by OR-ing the desired bitmask flag
            definitions, defined in ssl.h:
            - \c SSL_FLAG_ACCEPT_SERVER_NAME_LIST
            - \c SSL_FLAG_ENABLE_RECV_BUFFER
            - \c SSL_FLAG_ENABLE_SEND_BUFFER
            - \c SSL_FLAG_ENABLE_SEND_EMPTY_FRAME
            - \c SSL_FLAG_NO_MUTUAL_AUTH_REQ
            - \c SSL_FLAG_REQUIRE_MUTUAL_AUTH

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

Additionally, the following flag must \b not be defined:
+ \c \__DISABLE_SSL_SESSION_FLAGS_API__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param flagsDTLS            Bitmask of flags to set for the given connection's
                            context. They can be retrieved by calling
                            DTLS_getSessionFlags().

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@note       To avoid clearing any flags that are already set, you should first
            call DTLS_getSessionFlags(), then OR the returned value with the
            desired new flag, and only then call DTLS_setSessionFlags().

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/

MOC_EXTERN sbyte4  DTLS_setSessionFlags(sbyte4 connectionInstance, ubyte4 flagsSSL);
/** 
@brief      Enable dynamic management of a connection's features.

@details    This function enables dynamic management (enabling and disabling)
            of selected features for a specific DTLS session's connection
            instance. (The initial value for these settings is defined in ssl.h.)

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

Additionally, the following flag must \b not be defined:
+ \c \__DISABLE_SSL_IOCTL_API__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param setting              SSL feature flag to dynamically alter; see SSL
                            ioctl settings in ssl.h.
@param value                Value to assign to the \p setting flag.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_ioctl(sbyte4 connectionInstance, ubyte4 setting, void *value);

/** 
@brief      Get the SSL alert code for a Mocana SoT Platform error.

@details    This function returns the SSL alert code for the specified Mocana
            SoT Platform error (from merrors.h), as well as the alert class
            (\c SSLALERTLEVEL_WARNING or \c SSLALERTLEVEL_FATAL). See @ref ssl_alert_codes for the list of alert definitions.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_SSL_ALERTS__

Additionally, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param lookupError          Mocana SoT Platform error value to look up.
@param pRetAlertId          On return, pointer to SSL alert code.
@param pAlertClass          On return, pointer to alert class definition value.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_lookupAlert(sbyte4 connectionInstance, sbyte4 lookupError, sbyte4 *pRetAlertId, sbyte4 *pAlertClass);

/** 
@brief      Send an SSL alert message to a DTLS peer.

@details    This function sends an SSL alert message to an DTLS peer. Typical
            usage is to look up an error code using DTLS_lookupAlert(), and then send the alert message using the DTLS_sendAlert function.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_SSL_ALERTS__

Additionally, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param alertId              SSL alert code.
@param alertClass           SSL alert class definition value.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_sendAlert(sbyte4 connectionInstance, sbyte4 alertId, sbyte4 alertClass);

/** 
@brief      Enable specified ciphers.

@details    This function dynamically enables only those ciphers that are
            specified in the function call. If none of the specified ciphers
            match those supported by NanoDTLS and enabled in your implementation, an error is returned.

            This function must not be called before a connection is established
            (see DTLS_connect()), but must be called before DTLS_start().

@ingroup    dtls_functions

@since 3.06
@version 3.2 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_SSL_CIPHER_SUITES_SELECT__

Additionally, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param pCipherSuiteList     Pointer to value (or array of values) representing
                            the desired cipher ID(s).\n
                            Be sure not to specify only streaming (RC4)
                            ciphers. Streaming ciphers do not conform to the
                            DTLS protocol, and so will never be chosen by the
                            server during handshaking. Therefore, if only
                            streaming ciphers are enabled, the handshake
                            will never succeed.\n
                            Values are as specified per RFC 4346 for the TLS
                            Cipher Suite Registry; refer to the following Web
                            page: http://www.iana.org/assignments/tls-parameters.
@param listLength           Number of entries in \p pCipherSuiteList.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_enableCiphers(sbyte4 connectionInstance, ubyte2 *pCipherSuiteList, ubyte4 listLength);

#if (defined( __ENABLE_DIGICERT_SSL_ECDH_SUPPORT__)   || \
        defined(__ENABLE_DIGICERT_SSL_ECDHE_SUPPORT__)|| \
        defined(__ENABLE_DIGICERT_SSL_ECDH_ANON_SUPPORT__) )

/**
@brief      Enable ECC curves.

@details    This function dynamically enables ECC curves that are
            specified in the function call. If none of the specified curves
            match those supported by NanoDTLS %client/server and enabled in
            your implementation, an error is returned.

            The function must not be called before a connection is established,

@ingroup    dtls_functions

@since 1.41
@version 1.41 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_SSL_CIPHER_SUITES_SELECT__

Additionally, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_SSL_ECDH_SUPPORT__
+ \c \__ENABLE_DIGICERT_SSL_ECDHE_SUPPORT__
+ \c \__ENABLE_DIGICERT_SSL_ECDH_ANON_SUPPORT__
+ \c \__ENABLE_DIGICERT_SSL_CLIENT__
+ \c \__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__
+ \c \__ENABLE_DIGICERT_SSL_SERVER__
+ \c \__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from SSL_connect().
@param pECCCurvesList       Pointer to value (or array of values) representing
                              the desired ECC curves.
@param listLength           Number of entries in \p pECCCurvesList.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_enableECCCurves(sbyte4 connectionInstance,
                                        enum tlsExtNamedCurves* pECCCurvesList,
                                        ubyte4 listLength);
#endif

/** 
@brief      Get a connection's ciphers and ecCurves.

@details    This function retrieves the specified connection's cipher and
            ecCurves.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param pCipherId            On return, pointer to the connection's cipher value.
@param pPeerEcCurves        On return, pointer to the connection's supported
                            ecCurves values (as a bit field built by OR-ing
                            together shift-left combinations of bits shifted
                            by the value of \c tlsExtNamedCurves enumerations).

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_getCipherInfo( sbyte4 connectionInstance, ubyte2* pCipherId, ubyte4* pPeerEcCurves);

/** 
@brief      Renegotiate a NanoDTLS session.

@details    This function causes a %client or server to renegotiate a NanoDTLS
            session. Renegoatiation can be necessary in a variety of
            circumstances, including:
            - Reducing attack vulnerability after a connection has been active
                for a long time.
            - Enhancing security by using stronger encryption.
            - Performing mutual authentication.

            The peer can ignore the rehandshake request or send back an
            \c SSL_ALERT_NO_RENEGOTIATION alert.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_SSL_REHANDSHAKE__

Additionally, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_initiateRehandshake(sbyte4 connectionInstance);

/** 
@brief      Check a NanoDTLS client's or server's timer to provide time to the
            NanoDTLS stack.
            
@details    This function checks a NanoDTLS client's or server's timer. Your
            application should call this function on every clock tick (every
            300 to 500 milliseconds) to provide time to the NanoDTLS stack.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_checkHandshakeTimer(sbyte4 connectionInstance);

#if (defined (__ENABLE_DIGICERT_DTLS_SRTP__) && defined (__ENABLE_DIGICERT_SRTP_PROFILES_SELECT__))
/**
@brief      Enable specified SRTP profiles.

@details    This function dynamically enables only those SRTP profiles that
            are specified in the function call. If none of the specified
            profiles match those supported by NanoDTLS and enabled in your
            implementation, an error is returned.

@ingroup    dtls_functions

@since 5.1
@version 5.1 and later

@flags
To enable this function, the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_SRTP__
+ \c \__ENABLE_DIGICERT_SRTP_PROFILES_SELECT__

Additionally, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect()
                            or DTLS_acceptConnection().
@param pSrtpProfileList     Pointer to value (or array of values) representing
                            the desired profile ID(s).
@param listLength           Number of entries in \p pSrtpProfileList.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to client and server.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_enableSrtpProfiles(sbyte4 connectionInstance, ubyte2 *pSrtpProfileList, ubyte4 listLength);
#endif

#if defined(__ENABLE_DIGICERT_DTLS_CLIENT__)

/* ywang NOTE: temporarily use hard code number to pass compile time */

/** 
@brief      Get connection instance's identifying information.

@details    This function retrieves identifying information for the
            connection instance's context. This information can be saved for
            DTLS session reuse, allowing subsequent connections to be made
            much more quickly than the initial connection.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect
@param sessionIdLen         Pointer to number of bytes in $sessionId$.
@param sessionId            Buffer for returned session ID.
@param masterSecret         Buffer for returned master secret.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients only.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_getClientSessionInfo(sbyte4 connectionInstance, ubyte* sessionIdLen, ubyte sessionId[32], ubyte masterSecret[48]);

/** 
@brief      Specify the server name required by the %client.

@details    This function specifies the server name requested by the
            %client. This enables a %client to tell a server the server name
            the %client is attempting to connect to. This may facilitate
            secure connections to servers that host multiple virtual servers
            at a single underlying network address.

@ingroup    dtls_functions

@since 3.06
@version 3.1.1 and later

@flags
To enable this function, the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param serverName           Pointer to string containing a host name.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_setServerNameIndication(sbyte4 connectionInstance,
                                                const char* serverName);

#if defined(__ENABLE_DIGICERT_MULTIPLE_COMMON_NAMES__)
/** 
@brief      Specify a list of DNS names acceptable to the %client.

@details    This function specifies a list of DNS names that when matched to
            the certificate subject name will enable a connection.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_MULTIPLE_COMMON_NAMES__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param cnMatchInfos         Pointer to CNMatchInfo structure (defined in
                            ca_mgmt.h) containing acceptable DNS names. The
                            \c flags field is a bit combination of \c matchFlag
                            enumerations (see ca_mgmt.h). The length of the
                            array is indicated by setting the \c name field of
                            the array's final element to \c NULL.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients only.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_setDNSNames( sbyte4 connectionInstance, const CNMatchInfo* cnMatchInfo);
#endif
#endif

/** 
@brief      Initialize NanoDTLS %client or %server internal structures.

@details    This function initializes NanoDTLS %client/server internal
            structures. Your application should call this function before
            staring the application servers.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param numServerConnections     Maximum number of NanoDTLS %server
                                connections to allow. (Each connection
                                requires only a few bytes of memory.) If
                                operating in dual mode, this is the sum of
                                the synchronous and asynchronous %server
                                connections.
@param numClientConnections     Maximum number of NanoDTLS %client
                                connections to allow.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_init(sbyte4 numServerConnections, sbyte4 numClientConnections);

#if defined(__ENABLE_DIGICERT_SSL_CUSTOM_RNG__)
/**
@brief      Initialize NanoDTLS %client or %server internal structures with custom RNG.

@details    This function initializes NanoDTLS %client/server internal
            structures with a custom RNG. Your application should call this function before
            staring the application servers.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

Additionally, the following flags must be defined:
+ \c \__ENABLE_DIGICERT_SSL_CUSTOM_RNG__

@inc_file dtls.h

@param numServerConnections     Maximum number of NanoDTLS %server
                                connections to allow. (Each connection
                                requires only a few bytes of memory.) If
                                operating in dual mode, this is the sum of
                                the synchronous and asynchronous %server
                                connections.
@param numClientConnections     Maximum number of NanoDTLS %client
                                connections to allow.
@param rngFun                   Function pointer to the RNG method
@param arg                      The argument used by the RNG method, typically
                                a randomContext.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_initEx(sbyte4 numServerConnections, sbyte4 numClientConnections,
                              RNGFun rngFun, void* arg);
#endif

/** 
@brief      Get a pointer to the connection's most recently receiveed message.

@details    This function returns a pointer (through the \p pBytesReceived
            parameter) to the specified connection's most recently received
            message. Typically, you'll call this function and then call
            DTLS_getRecvBuffer() to get the pointer to the decrypted data.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

Additionally, the following flags must be defined:
+ \c \__ENABLE_DIGICERT_SSL_ASYNC_API_EXTENSIONS__

@inc_file dtls.h

@param connectionInstance       Connection instance returned from
                                DTLS_connect().
@param pBytesReceived           On return, pointer to the packet or message
                                received from the UDP/IP stack.
@param numBytesReceived         On return, number of bytes in \p BytesReceived.
@param ppRetBytesReceived       On return, pointer to buffer containing
                                number of bytes remaining to be read.
@param pRetNumRxBytesRemaining  On return, pointer to number of bytes in
                                \p ppRetBytesReceived.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_recvMessage(sbyte4 connectionInstance, ubyte *pBytesReceived, ubyte4 numBytesReceived,
                       ubyte **ppRetBytesReceived, ubyte4 *pRetNumRxBytesRemaining);

/** 
@brief      Send data to a connected server/client.

@details    This function sends data to a connected server/client. It should
            not be called until a secure NanoDTLS connection is established
            between the %client and %server.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param pBuffer              Pointer to buffer containing the data to send.
@param bufferSize           Number of bytes in \p pBuffer.
@param pBytesSent           On return, pointer to number of bytes
                            successfully sent.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@note This function should not be called until after a $funcPtrOpenStateUpcall$
upcall event.

@remark     This function is applicable to clients and servers.

@code
static void DTLS_EXAMPLE_helloWorld(int connectionInstance)
{
    sbyte4 bytesSent = 0;
    sbyte4 status;

    status = DTLS_sendMessage(connInstance,
                                   "hello world!", 12,
                                   &bytesSent);
}
@endcode

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_sendMessage(sbyte4 connectionInstance, sbyte *pBuffer, sbyte4 bufferSize, sbyte4 *pBytesSent);

/**
@brief      Close a NanoDTLS session and release resources.

@details    This function closes a NanoDTLS session and releases all the
            resources that are managed by the NanoDTLS %client/server.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@note       This function does not close UDP sockets. Your integration code
            should explicitly close all UDP sockets defined in \c peerDescr
            connection descriptors.

@remark     This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_closeConnection(sbyte4 connectionInstance);

/**
@brief      Get a copy of the connection's send data buffer.

@details    This function returns a copy (through the \p data parameter) of
            the specified connection's most recently sent data buffer.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param data                 On return, pointer to the buffer containing the
                            data in the connection's send buffer.
@param len                  On return pointer to number of bytes in \p data.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_getSendBuffer(sbyte4 connectionInstance, ubyte *data, ubyte4 *len);

/**
@brief      Get a pointer to the connection's receive data buffer (the socket
            buffer itself).

@details    This function returns a pointer (through the \p data parameter) to
            the specified connection's most recently received data buffer
            (the socket buffer itself).

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect().
@param data                 On return, pointer to the address of the
                            connection's receive buffer.
@param len                  On return pointer to number of bytes in \p data.
@param pRetProtocol         On return, the DTLS protocol type for \p data
                            (usually 23 == SSL Application Data)

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark This function is applicable to clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_getRecvBuffer(sbyte4 connectionInstance, ubyte **data, ubyte4 *len, ubyte4 *pRetProtocol);

#if defined(__ENABLE_DIGICERT_TLS13__)

#if defined(__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__) && defined(__ENABLE_DIGICERT_DTLS_SERVER__)
/**
@brief      Sends a post-handshake authentication request to client

@details    Sends a post-handshake authentication request to client.

@ingroup    dtls_functions

@flags
To enable this function, the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__
+ \c \__ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__
and also define the flag
+ \c \__ENABLE_DIGICERT_TLS13__

@inc_file dtls.h

@param  connectionInstance  Connection instance returned from SSL_connect().

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to synchronous and asynchronous
            clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN MSTATUS DTLS_sendPosthandshakeAuthCertificateRequest(sbyte4 connectionInstance);
#endif

/**
@brief      Sends a key update request

@details    Sends a key update request

@ingroup    dtls_functions

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__
and also define the flag
+ \c \__ENABLE_DIGICERT_TLS13__

@inc_file dtls.h

@param  connectionInstance  Connection instance returned from SSL_connect().
@param  updateRequest       1 for initiator.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to synchronous and asynchronous
            clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN MSTATUS DTLS_sendKeyUpdateRequest(sbyte4 connectionInstance, ubyte updateRequest);

#if (defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__))

/**
@brief      Set the recv early data size.

@details    This function sets the recv early data size for the server.
            Server can recieve early Data of size less than or equal to
            this value. MaxEarlyDataSize per session should be less than
            or equal to this value

@ingroup    dtls_functions

@flags
To enable this function, the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__
+ \c \__ENABLE_DIGICERT_TLS13__
+ \c \__ENABLE_DIGICERT_TLS13_PSK__
+ \c \__ENABLE_DIGICERT_TLS13_0RTT__

@inc_file dtls.h

@param  connectionInstance  Connection instance returned from SSL_connect().
@param  earlyDataSize       recv early data size to set.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to synchronous and asynchronous
            clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_setRecvEarlyDataSize(sbyte4 connectionInstance,
                                            sbyte4 recvEarlyDataSize);

/**
@brief      Set the max early data size.

@details    This function sets (defines) the max early data size
            use during connection negotiations.

@ingroup    dtls_functions

@flags
To enable this function, the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__
+ \c \__ENABLE_DIGICERT_TLS13__
+ \c \__ENABLE_DIGICERT_TLS13_PSK__
+ \c \__ENABLE_DIGICERT_TLS13_0RTT__

@inc_file dtls.h

@param  connectionInstance  Connection instance returned from SSL_connect().
@param  earlyDataSize       max early data size to set.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to synchronous and asynchronous
            clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_setMaxEarlyDataSize(sbyte4 connectionInstance,
                                           sbyte4 earlyDataSize);

/**
@brief      Set the max early data.

@details    This function sets the early data which should be sent if 0-RTT is being used.
            The early data is not copied. It is a shallow copy.
            Application owns the memory.

@ingroup    dtls_functions

@flags
To enable this function, the following flags must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__
+ \c \__ENABLE_DIGICERT_TLS13__
+ \c \__ENABLE_DIGICERT_TLS13_PSK__
+ \c \__ENABLE_DIGICERT_TLS13_0RTT__

@inc_file dtls.h

@param  connectionInstance  Connection instance returned from SSL_connect().
@param  pEarlyData          Early data to set.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to synchronous and asynchronous
            clients and servers.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_setEarlyData(sbyte4 connectionInstance, 
                                    ubyte* pEarlyData, ubyte4 earlyDataSize);

/**
@brief      Function to set the callback to pass data
            to the application received during the SSL handshake.

@details    This function sets the callback function, which is invoked
            by the stack when it receives Application Data
            during the handshake is in progress. TLS 1.3 provides such a provision.

@since
@version

@flags
To enable this function, at least one of the following flags must be defined:
+ \c \__ENABLE_DIGICERT_TLS13__
+ \c \__ENABLE_DIGICERT_TLS13_PSK__
+ \c \__ENABLE_DIGICERT_TLS13_0RTT__

@inc_file dtls.h

@param connectionInstance                    Connection instance returned from
                                             SSL_connect()/SSL_acceptConnection().

@param funcPtrTLS13ApplicationDataCallback   Function pointer to a valid function,
                                             which handles the data.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@funcdoc dtls.c
*/
MOC_EXTERN sbyte4
DTLS_setReceiveApplicationDataCallback(sbyte4 (*funcPtrTLS13ApplicationDataCallback)(sbyte4 connectionInstance,
                                                                                     ubyte *pData, ubyte4 dataLen,
                                                                                     dataState state));
#endif
#endif /* __ENABLE_DIGICERT_TLS13__ */

/* client */
#ifdef __ENABLE_DIGICERT_DTLS_CLIENT__
/**
@brief      Create a NanoDTLS %client connection descriptor.

@details    This function creates a connection descriptor for a secure NanoDTLS
            connection with a remote %server.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__

@inc_file dtls.h

@param pPeerDescr       NanoDTLS connection descriptor returned by a call to
                          \c connect().
@param sessionIdLen     Number of bytes in \p sessionId, excluding the \c NULL
                          terminator.
@param sessionId        Pointer to session ID.
@param masterSecret     Pointer to master secret for the session.
@param dnsName          Pointer to expected DNS name of the server's certificate.
@param pCertStore       Pointer to SoT Platform certificate store that
                          contains the DTLS connection's certificate (as a
                          trust point or identity).

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to %clients only.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_connect(peerDescr *pPeerDescr, ubyte sessionIdLen, ubyte * sessionId, ubyte * masterSecret,
                                const sbyte* dnsName, struct certStore* pCertStore);

/** 
@brief      Start establishing a secure client-server connection.

@details    This function begins the process of establishing a secure
            connection between a %client and %server by sending a DTLS \c Hello message to a %server.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_CLIENT__

@inc_file dtls.h

@param connectionInstance   Connection instance returned from DTLS_connect.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to clients only.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4  DTLS_start(sbyte4 connectionInstance);
#endif

#if defined(__ENABLE_DIGICERT_DTLS_SERVER__)
/** 
@brief      Register a secure NanoDTLS connection.

@details    This function registers a secure NanoDTLS connection.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param pPeerDescr       DTLS connection descriptor returned by a call to
                          \c accept().
@param pCertStore       Pointer to SoT Platform certificate store that
                          contains the DTLS connection's certificate (as a
                          trust point or identity).

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to servers only.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_acceptConnection(peerDescr *pPeerDescr,
                                        struct certStore* pCertStore);

/** 
@brief      Get a DTLS connection instance for the specified src-dst connection.

@details    This function returns a connection instance for the specified
            src-dst connection. The returned connection instance can be used
            as a parameter in subsequent calls to NanoDTLS server functions.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param srcAddr      Source's IP address.
@param srcPort      Source's port number.
@param peerAddr     Peer's IP address.
@param peerPort     Peer's port number.

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to servers only.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_getConnectionInstance(MOC_IP_ADDRESS srcAddr, ubyte2 srcPort, MOC_IP_ADDRESS peerAddr, ubyte2 peerPort);

/** 
@brief      Get a server's next open %client connection instance.

@details    This function returns a server's next open %client connection
            instance. Typically your application will call this function in
            an iterative fashion to examine all a server's %client
            connections in turn, performing necessary message processing and
            communication for each connection.

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param pCookie              At function call, reference to opaque cookie that
                            points to previously returned open connection
                            instance. (The first time you call this function,
                            use a value of \c NULL.) On return, reference to
                            updated cookie pointing to next connection
                            instance. (Save this value for subsequent calls
                            to this function.)
@param pConnectionInstance  On return, pointer to next open connection instance.
@param ppRetPeerDescr       On return, pointer to DTLS connection descriptor
                            corresponding to the next open connection
                            instance (\p pConnectionInstance).

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to servers only.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_getNextConnectionInstance(ubyte4 *pCookie, sbyte4 *pConnectionInstance, const peerDescr **ppRetPeerDescr);

/**
@brief      Verify a client's legitimacy by using the provided cookie.

@details    This function uses a server-generated stateless cookie to verify
            that a known %client is located at its claimed IP address,
            thereby preventing DOS (denial of service) attacks.

            Before calling this function (but after the successful return of
            DTLS_acceptConnection()), the \c DTLS_SET_HELLO_VERIFIED ioctl
            must be set to ensure that the server's handshake and record
            sequence numbers are set correctly. Use the following call:
            <tt>DTLS_ioctl(connectionInstance, DTLS_SET_HELLO_VERIFIED, 1);</tt>

@ingroup    dtls_functions

@since 3.06
@version 3.06 and later

@flags
To enable this function, the following flag must be defined:
+ \c \__ENABLE_DIGICERT_DTLS_SERVER__

@inc_file dtls.h

@param peerAddr     Client's IP address.
@param pReceived    Pointer to buffer containing \c Hello message received
                    from %client.
@param length       Number of bytes in \c Hello message (\p pReceived).
@param pToSend      Pointer to buffer containing \c HelloVerifyRequest message,
                    which contains the cookie generated by the %server for the %client.
@param pToSendLen   Pointer to number of bytes in \c HelloVerifyRequest message
                    (\p pToSend).

@return     \c OK (0) if successful; otherwise a negative number error code
            definition from merrors.h. To retrieve a string containing an
            English text error identifier corresponding to the function's
            returned error status, use the \c DISPLAY_ERROR macro.

@remark     This function is applicable to servers only.

@funcdoc dtls.h
*/
MOC_EXTERN sbyte4 DTLS_verifyClientHelloCookie(MOC_IP_ADDRESS peerAddr, ubyte *pReceived, ubyte4 length, ubyte *pToSend, ubyte4 *pToSendLen);
#endif
#ifdef __cplusplus
}
#endif

#endif /* defined(__ENABLE_DIGICERT_DTLS_SERVER__) || defined(__ENABLE_DIGICERT_DTLS_CLIENT__) */
#endif /* __DTLS_H__ */
