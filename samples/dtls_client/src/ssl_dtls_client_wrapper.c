/*
 * ssl_dtls_client_wrapper.c
 *
 * wrapper of both a SSL and a DTLS server.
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

#if defined(__ENABLE_DIGICERT_DTLS_CLIENT_EXAMPLE__) && !defined(__ENABLE_DIGICERT_DTLS_SERVER_EXAMPLE__)
#if defined(__ENABLE_DIGICERT_EXAMPLES__) || defined(__ENABLE_DIGICERT_BIN_EXAMPLES__)

#include "../common/mtypes.h"
#include "../common/mdefs.h"
#include "../common/merrors.h"
#include "../common/mrtos.h"
#include "../common/mudp.h"
#include "../common/mocana.h"
#include "../common/mstdlib.h"
#include "../common/debug_console.h"

#include "ssl_cert_utils.h"

#include <stdio.h>
#include <stdlib.h>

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

#ifdef __RTOS_WIN32__
#define TPM2_CONFIGURATION_FILE "tpm2.conf"
#else
#include "../common/tpm2_path.h"
#endif

/*------------------------------------------------------------------*/
/* Hard coded parameter defaults.                                   */
/*------------------------------------------------------------------*/
#define DEFAULT_KEYSTORE_DIRECTIORY 	 "./keystore"
#define SSLC_DTLS_WRAP_DEF_IP            "127.0.0.1"
//#define SSLC_DTLS_WRAP_DEF_PORT        SSL_DEFAULT_TCPIP_PORT
#define SSLC_DTLS_WRAP_DEF_PORT          (1440)
#define SSLC_DTLS_WRAP_DEF_KEYSTORE      DEFAULT_KEYSTORE_DIRECTIORY
#define SSLC_DTLS_WRAP_DEF_VERSION       (253)
#define SSLC_DTLS_WRAP_DEF_PAGENAME      "Test"
#define SSLC_DTLS_WRAP_DEF_ISSSL	     (0)
#define SSLC_DTLS_WRAP_DEF_SERVERNAME    "webapptap.securitydemos.net"

#ifdef __ENABLE_DIGICERT_ECC__

#define SSLC_DTLS_WRAP_DEF_SERVERCERT           "ECCCertCA384.der"

#define SSLC_DTLS_WRAP_DEF_CLIENTCERT           "ClientECCCertCA384.der"
#if (defined(__ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__))
#define SSLC_DTLS_WRAP_DEF_CLIENTBLOB           "ClientECCCertCA384Key.pem"
#else
#define SSLC_DTLS_WRAP_DEF_CLIENTBLOB           "ClientECCCertCA384Key.dat"
#endif

#else /*__ENABLE_DIGICERT_ECC__*/
#ifndef __DISABLE_DIGICERT_SSL_RSA_SUPPORT__


#define SSLC_DTLS_WRAP_DEF_SERVERCERT    "RSACertCA.der"
#define SSLC_DTLS_WRAP_DEF_CLIENTCERT    "ClientRSACert.der"
#define SSLC_DTLS_WRAP_DEF_CLIENTBLOB    "ClientRSACertKey.pem"
#endif
#endif

#if defined(__ENABLE_DIGICERT_TAP__)
#include "../common/tpm2_path.h"
#define DEF_TAP_KEYSOURCE           "TPM2"
#endif  /* __ENABLE_DIGICERT_TAP__ */

/*------------------------------------------------------------------*/
/* Parameters filled in from args (or elsewhere)                    */
/*------------------------------------------------------------------*/
static char * 		   sslc_dtls_wrap_ServerIpAddr   = NULL;
static unsigned short  sslc_dtls_wrap_ServerPort     = SSLC_DTLS_WRAP_DEF_PORT;
static char * 		   sslc_dtls_wrap_ServerName     = NULL;
static char * 		   sslc_dtls_wrap_KeyStore       = NULL;
static unsigned short  sslc_dtls_wrap_DtlsVersion    = SSLC_DTLS_WRAP_DEF_VERSION;
static char * 		   sslc_dtls_wrap_PageName       = NULL;
static unsigned short  sslc_dtls_wrap_isSSL		     = SSLC_DTLS_WRAP_DEF_ISSSL;
static char * 		   sslc_dtls_wrap_ServerCert     = NULL;
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__
static char *          sslc_dtls_wrap_ClientCert     = NULL;
static char *          sslc_dtls_wrap_ClientBlob     = NULL;
static unsigned short  sslc_dtls_wrap_ClientCertCb   = 0;
#endif
static intBoolean      sslc_dtls_wrap_getArgs_called = 0;

#if (defined(__ENABLE_DIGICERT_TAP__))
static sbyte *                  sslc_dtls_tap_keySource       = NULL;
static char *                   sslc_dtls_tap_configFile      = NULL;

static ubyte2                   sslc_dtls_TapProvider         = 0;
static TAP_Context              *g_pTapContext                = NULL;
static TAP_EntityCredentialList *g_pTapEntityCred             = NULL;
static TAP_CredentialList       *g_pTapKeyCred                = NULL;
static TAP_ModuleList g_moduleList                            = { 0 };
#endif /* __ENABLE_DIGICERT_TAP__ */

#if (defined(__ENABLE_DIGICERT_TLS13__))
static char *                   sslc_dtls_key_update      = NULL;
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__))
static char *                   sslc_dtls_new_ticket      = NULL;
#if (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
static char *                   sslc_dtls_early_data      = NULL;
#endif
#endif
#endif

/*------------------------------------------------------------------*/
/* External Function Declarations                                   */
/*------------------------------------------------------------------*/
extern sbyte4 SSL_CLIENTEXAMPLE_getArgs(int argc, char *argv[]);
extern int    SSL_CLIENTEXAMPLE_main(void* dummy);
extern sbyte4 DTLS_CLIENTEXAMPLE_getArgs(int argc, char *argv[]);
extern int    DTLS_CLIENTEXAMPLE_main(void* dummy);

/*------------------------------------------------------------------*/
/* Forward Declarations                                             */
/*------------------------------------------------------------------*/
extern int DTLS_CLIENTEXAMPLE_main(void* dummy);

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

#define SSL_NUM_ARGS 9

#ifdef __ENABLE_DIGICERT_TLS13__
#ifdef __ENABLE_DIGICERT_TLS13_PSK__
#ifdef __ENABLE_DIGICERT_TLS13_0RTT__
#define DTLS_NUM_ARGS 31
#else
#define DTLS_NUM_ARGS 29
#endif
#else
#define DTLS_NUM_ARGS 27
#endif
#else
#define DTLS_NUM_ARGS 25
#endif

static char * ssl_args[SSL_NUM_ARGS] =
{
		"SSL_CLIENT_ASYNC_EXAMPLE",
#ifdef __ENABLE_DIGICERT_IPV6__
		"-ssl_ip", "::01",
#else
		"-ssl_ip", "127.0.0.1",
#endif
		"-ssl_port", "1440",
		"-ssl_servername", "ssltest.mocana.com",
		"-ssl_certpath", "../keystore",
};

static char * dtls_args[DTLS_NUM_ARGS] =
{
		"SSL_DTLS_CLIENT_WRAPPER_EXAMPLE",
#ifdef __ENABLE_DIGICERT_IPV6__
		"-dtls_c_ip", "::01",
#else
		"-dtls_c_ip", "127.0.0.1",
#endif
		"-dtls_c_port", "1440",
		"-dtls_c_servername", "ssltest.mocana.com",
		"-dtls_c_certpath", "../keystore/",
		"-dtls_c_dtlsversion", "255",
		"-dtls_c_pagename", "Test",
        "-dtls_c_server_cert","RSACertCA.der",
        "-dtls_c_client_cert", "ClientRSACert.der",
        "-dtls_c_client_keyblob","ClientRSACertKey.dat",
        "-dtls_c_client_cert_cb", "0",
        "-dtls_c_tap_keysource",TPM2_CONFIGURATION_FILE,
        "-dtls_c_tap_config_file","TPM2",
#ifdef __ENABLE_DIGICERT_TLS13__
        "-dtls_c_key_update","0",
#ifdef __ENABLE_DIGICERT_TLS13_PSK__
        "-dtls_c_new_session_ticket","0",
#ifdef __ENABLE_DIGICERT_TLS13_0RTT__
        "-dtls_c_early_data", "",
#endif
#endif
#endif
};

/*------------------------------------------------------------------*/
static void
setWrapperStringParameter(char** param, char* value)
{
	*param = MALLOC((DIGI_STRLEN((const sbyte *)value))+1);
	DIGI_MEMCPY(*param, value, DIGI_STRLEN((const sbyte *)value));
	(*param)[DIGI_STRLEN((const sbyte *)value)] = '\0';
}

/*------------------------------------------------------------------*/

static sbyte4
SSL_DTLS_CLIENTEXAMPLE_uninitVariables()
{
	MSTATUS status = OK;
	if (NULL != sslc_dtls_wrap_ServerIpAddr)
	{
		FREE(sslc_dtls_wrap_ServerIpAddr);
	}
	if (NULL != sslc_dtls_wrap_ServerName)
	{
		FREE(sslc_dtls_wrap_ServerName);
	}
	if (NULL != sslc_dtls_wrap_KeyStore)
	{
		FREE(sslc_dtls_wrap_KeyStore);
	}
	if (NULL != sslc_dtls_wrap_PageName)
	{
		FREE(sslc_dtls_wrap_PageName);
	}
	if (NULL != sslc_dtls_wrap_ServerCert)
	{
		FREE(sslc_dtls_wrap_ServerCert);
	}
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__
    if (NULL != sslc_dtls_wrap_ClientCert)
    {
        FREE(sslc_dtls_wrap_ClientCert);
    }
    if (NULL !=sslc_dtls_wrap_ClientBlob)
    {
        FREE(sslc_dtls_wrap_ClientBlob);
    }
#endif
#if (defined(__ENABLE_DIGICERT_TAP__))
    if (NULL !=sslc_dtls_tap_keySource)
    {
        FREE(sslc_dtls_tap_keySource);
    }
	if (NULL !=sslc_dtls_tap_configFile)
    {
        FREE(sslc_dtls_tap_configFile);
    }
#endif
#if (defined(__ENABLE_DIGICERT_TLS13__))
	if (NULL != sslc_dtls_key_update)
    {
        FREE(sslc_dtls_key_update);
    }
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__))
	if (NULL != sslc_dtls_new_ticket)
    {
        FREE(sslc_dtls_new_ticket);
    }
#if (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
	if (NULL != sslc_dtls_early_data)
    {
        FREE(sslc_dtls_early_data);
    }
#endif
#endif
#endif

	return status;
}

static void
ssl_getArgs(char* port)
{
	int i = 0;
	for (i = 0; i < SSL_NUM_ARGS; i++) {
		if(i == 2) ssl_args[i] = sslc_dtls_wrap_ServerIpAddr;
		if(i == 4)
		{
			snprintf(port, 8, "%d", sslc_dtls_wrap_ServerPort);
			ssl_args[i] = port;
		}
		if(i == 6) ssl_args[i] = sslc_dtls_wrap_ServerName;
		if(i == 8) ssl_args[i] = sslc_dtls_wrap_KeyStore;
	}

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
	for (i = 0; i < SSL_NUM_ARGS; i++) {
		myPrintInt("DBG:: ssl_args[", i);
		myPrintStringNL("]= ", ssl_args[i]);
	}
#endif
}

static void
dtls_getArgs(char* port, char* version, char *clientCertCb)
{
	int i = 0;
	for (i = 0; i < DTLS_NUM_ARGS; i++) {
		if(i == 2) dtls_args[i] = sslc_dtls_wrap_ServerIpAddr;
		if(i == 4)
		{
			snprintf(port, 8, "%d", sslc_dtls_wrap_ServerPort);
			dtls_args[i] = port;
		}
		if(i == 6) dtls_args[i] = sslc_dtls_wrap_ServerName;
		if(i == 8) dtls_args[i] = sslc_dtls_wrap_KeyStore;
		if(i == 10)
		{
			snprintf(version, 12, "%d", sslc_dtls_wrap_DtlsVersion);
			dtls_args[i] = version;
		}
		if(i == 12) dtls_args[i] = sslc_dtls_wrap_PageName;
		if(i == 14) dtls_args[i] = sslc_dtls_wrap_ServerCert;
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__
		if(i == 16) dtls_args[i] = sslc_dtls_wrap_ClientCert;
		if(i == 18) dtls_args[i] = sslc_dtls_wrap_ClientBlob;
		if(i == 20)
        {
            snprintf(clientCertCb, 2, "%d", sslc_dtls_wrap_ClientCertCb);
            dtls_args[i] = clientCertCb;
        }
#endif
#if (defined(__ENABLE_DIGICERT_TAP__))
        if(i == 22) dtls_args[i] = sslc_dtls_tap_keySource;
        if(i == 24) dtls_args[i] = sslc_dtls_tap_configFile;
#endif
#if (defined(__ENABLE_DIGICERT_TLS13__))
        if(i == 26) dtls_args[i] = sslc_dtls_key_update;
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__))
        if(i == 28) dtls_args[i] = sslc_dtls_new_ticket;
#if (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
        if (NULL == sslc_dtls_early_data)
		{
			/* empty out the argument name, index 30 is empty string */
            if(i == 29) dtls_args[i] = dtls_args[30];
		}
		else
		{
			/* set index 30 to the correct string */
            if(i == 30) dtls_args[i] = sslc_dtls_early_data;
		}
#endif
#endif
#endif /* __ENABLE_DIGICERT_TLS13__ */
	}

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
	for (i = 0; i < DTLS_NUM_ARGS; i++) {
		myPrintInt("DBG:: dtls_args[", i);
		myPrintStringNL("]= ", dtls_args[i]);
	}
#endif
}


/*------------------------------------------------------------------*/

static void
SSL_DTLS_CLIENTEXAMPLE_displayHelp(char *prog)
{

        (void) printf(" Usage: %s\n", prog);
        (void) printf(" <options>\n");
        (void) printf("  options:\n");
        (void) printf("    -ssl_dtls_ip             <server ip>        specifies the server ip\n");
        (void) printf("    -ssl_dtls_port           <udp port>        specifies the server port\n");
        (void) printf("    -ssl_dtls_servername     <server name> specifies the server name\n");
        (void) printf("    -ssl_dtls_certpath       <path to files>   specifies the directory path to the cert files\n");
        (void) printf("    -ssl_dtls_ca_cert        <CA cert name>       specifies the name of the CA cert file\n");
        (void) printf("    -ssl_dtls_client_cert    <client cert name>       specifies the name of the client cert\n");
        (void) printf("    -ssl_dtls_client_keyblob <client key blob name>       specifies the name of the client keyblob file\n");
        (void) printf("    -ssl_dtls_client_cert_cb <1/0>       Enable/Disable Client Cert Cb\n");
        (void) printf("    -ssl_dtls_dtlsversion    <Minor dtls version number>       specifies the  dtls minor version\n");
        (void) printf("    -ssl_dtls_pagename       <dtls pagename>       specifies the  dtls page name\n");
#if (defined(__ENABLE_DIGICERT_TAP__))
        (void) printf("    -ssl_dtls_tap_keysource      <TPM2|TPM1.2|PKCS11>   key source\n");
        (void) printf("    -ssl_dtls_tap_config_file    <tap_config_file>      TAP config file\n");
#endif
#if (defined(__ENABLE_DIGICERT_TLS13__))
        (void) printf("    -ssl_dtls_key_update          <1 or 0>   specify if key update request should be sent\n");
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__))
        (void) printf("    -ssl_dtls_new_session_ticket  <1 or 0>   specify if key new session ticket request should be sent\n");
#if (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
        (void) printf("    -ssl_dtls_early_data  <data>   Early data in hex form\n");
#endif
#endif
#endif
        (void) printf("\n");
} /* SSL_DTLS_CLIENTEXAMPLE_displayHelp */




extern sbyte4
SSL_DTLS_CLIENTEXAMPLE_getArgs(int argc, char *argv[])
{
	sbyte4 status = 0;
	int i;
	char *temp;

#if (defined(__ENABLE_DIGICERT_TAP__))
    int keySourceSet=0;
    int tapConfigFileSet = 0;
#endif

	int ipSet=0, portSet=0, serverNameSet=0, keyStoreSet=0, dtlsVersionSet=0,
		pageNameSet=0, isSslSet=0, serverCertSet=0, clientCertSet=0,clientBlobSet=0;

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
//	myPrintIntNL("Argc= ", argc);
//	for (i = 0; i < argc; i++) {
//		myPrintInt("Argv[", i);
//		myPrintStringNL("]= ", argv[i]);
//	}
#endif

        if ((2 <= argc) && ('?' == argv[1][0]))
        {
           SSL_DTLS_CLIENTEXAMPLE_displayHelp(argv[0]);
           return -1;
        }


	sslc_dtls_wrap_getArgs_called++;
	for (i = 1; i < argc; i++)
	{
		if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_ip") == 0)
		{
			if (++i < argc)
			{
				setWrapperStringParameter(&sslc_dtls_wrap_ServerIpAddr, argv[i]);
				ipSet = 1;
			}
			continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_port") == 0)
		{
			if (++i < argc)
			{
				temp = argv[i];
				sslc_dtls_wrap_ServerPort = (unsigned short) DIGI_ATOL((const sbyte *)temp,NULL);
				portSet = 1;
			}
			continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_servername") == 0)
		{
			{
				if (++i < argc)
				{
					setWrapperStringParameter(&sslc_dtls_wrap_ServerName, argv[i]);
					serverNameSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_certpath") == 0)
		{
			{
				if (++i < argc)
				{
					setWrapperStringParameter(&sslc_dtls_wrap_KeyStore, argv[i]);
					keyStoreSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_dtlsversion") == 0)
		{
			if (++i < argc)
			{
				temp = argv[i];
				sslc_dtls_wrap_DtlsVersion = (unsigned short) DIGI_ATOL((const sbyte *)temp,NULL);
				dtlsVersionSet = 1;
			}
			continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_pagename") == 0)
		{
			{
				if (++i < argc)
				{
					setWrapperStringParameter(&sslc_dtls_wrap_PageName, argv[i]);
					pageNameSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_isSSL") == 0)
		{
			if (++i < argc)
			{
				temp = argv[i];
				sslc_dtls_wrap_isSSL = (unsigned short) DIGI_ATOL((const sbyte *)temp,NULL);
				isSslSet = 1;
			}
			continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_ca_cert") == 0)
		{
			{
				if (++i < argc)
				{
					setWrapperStringParameter(&sslc_dtls_wrap_ServerCert, argv[i]);
					serverCertSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_server_cert") == 0)
		{
			{
				if (++i < argc)
				{
					setWrapperStringParameter(&sslc_dtls_wrap_ServerCert, argv[i]);
					serverCertSet = 1;
				}
				continue;
			}
		}
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_client_cert") == 0)
        {
            {
                if (++i < argc)
                {
                    setWrapperStringParameter(&sslc_dtls_wrap_ClientCert, argv[i]);
                    clientCertSet = 1;
                }
                continue;
            }
        }
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_client_keyblob") == 0)
        {
            {
                if (++i < argc)
                {
                    setWrapperStringParameter(&sslc_dtls_wrap_ClientBlob, argv[i]);
                    clientBlobSet = 1;
                }
                continue;
            }
        }
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_client_cert_cb") == 0)
		{
			if (++i < argc)
			{
				temp = argv[i];
				sslc_dtls_wrap_ClientCertCb = (unsigned short) DIGI_ATOL((const sbyte *)temp,NULL);
			}
			continue;
		}

#endif /* __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__ */

#if (defined(__ENABLE_DIGICERT_TAP__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_tap_keysource") == 0)
        {
            if (++i < argc)
            {
                setWrapperStringParameter((char**)&sslc_dtls_tap_keySource, argv[i]);
                keySourceSet = 1;
            }
            continue;
        }
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_tap_config_file") == 0)
        {
            {
                if (++i < argc)
                {
                    setWrapperStringParameter(&sslc_dtls_tap_configFile, argv[i]);
                    tapConfigFileSet = 1;
                }
                continue;
            }
        }
#endif
#if (defined(__ENABLE_DIGICERT_TLS13__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_key_update") == 0)
        {
            {
                if (++i < argc)
                {
                    setWrapperStringParameter(&sslc_dtls_key_update, argv[i]);
                }
                continue;
            }
        }
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_new_session_ticket") == 0)
        {
            {
                if (++i < argc)
                {
                    setWrapperStringParameter(&sslc_dtls_new_ticket, argv[i]);
                }
                continue;
            }
        }
#if (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_early_data") == 0)
        {
            {
                if (++i < argc)
                {
                    setWrapperStringParameter(&sslc_dtls_early_data, argv[i]);
                }
                continue;
            }
        }
#endif
#endif
#endif
	}
	/*Set defaults if nothing entered from command line*/
	if (!ipSet)
	{
		setWrapperStringParameter(&sslc_dtls_wrap_ServerIpAddr, SSLC_DTLS_WRAP_DEF_IP);
	}
	if (!portSet)
	{
		sslc_dtls_wrap_ServerPort = SSLC_DTLS_WRAP_DEF_PORT;
	}
	if (!serverNameSet)
	{
		setWrapperStringParameter(&sslc_dtls_wrap_ServerName, SSLC_DTLS_WRAP_DEF_SERVERNAME);
	}
	if (!keyStoreSet)
	{
		setWrapperStringParameter(&sslc_dtls_wrap_KeyStore, SSLC_DTLS_WRAP_DEF_KEYSTORE);
	}
	if (!dtlsVersionSet)
	{
		sslc_dtls_wrap_DtlsVersion = SSLC_DTLS_WRAP_DEF_VERSION;
	}
	if (!pageNameSet)
	{
		setWrapperStringParameter(&sslc_dtls_wrap_PageName, SSLC_DTLS_WRAP_DEF_PAGENAME);
	}
	if (!isSslSet)
	{
		sslc_dtls_wrap_isSSL = SSLC_DTLS_WRAP_DEF_ISSSL;
	}
	if (!serverCertSet)
	{
		setWrapperStringParameter(&sslc_dtls_wrap_ServerCert, SSLC_DTLS_WRAP_DEF_SERVERCERT);
	}
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__
    if (!clientCertSet)
    {
        setWrapperStringParameter(&sslc_dtls_wrap_ClientCert,SSLC_DTLS_WRAP_DEF_CLIENTCERT);
    }
    if (!clientBlobSet)
    {
        setWrapperStringParameter(&sslc_dtls_wrap_ClientBlob,SSLC_DTLS_WRAP_DEF_CLIENTBLOB);
    }
#endif

#if (defined(__ENABLE_DIGICERT_TAP__))
    if (!keySourceSet)
    {
        setWrapperStringParameter((char**)&sslc_dtls_tap_keySource, DEF_TAP_KEYSOURCE);
    }
    if (!tapConfigFileSet)
    {
        setWrapperStringParameter(&sslc_dtls_tap_configFile, TPM2_CONFIGURATION_FILE);
    }
    if(DIGI_STRCMP((const sbyte *)sslc_dtls_tap_keySource, (const sbyte *)"TPM2") == 0)
    {
        sslc_dtls_TapProvider = TAP_PROVIDER_TPM2;
    }
    else if(DIGI_STRCMP((const sbyte *)sslc_dtls_tap_keySource, (const sbyte *)"PKCS11") == 0)
    {
        sslc_dtls_TapProvider = TAP_PROVIDER_PKCS11;
    }
    else
    {
        status = ERR_TAP_NO_PROVIDERS_AVAILABLE;
    }
#endif
#if (defined(__ENABLE_DIGICERT_TLS13__))
	if (NULL == sslc_dtls_key_update)
	{
        setWrapperStringParameter(&sslc_dtls_key_update, "0");
	}
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__))
	if (NULL == sslc_dtls_new_ticket)
	{
        setWrapperStringParameter(&sslc_dtls_new_ticket, "0");
	}
#endif
#endif
	return status;
}

extern int
SSL_DTLS_CLIENTEXAMPLE_main(void* isSSL)
{
	MSTATUS status = OK;

	DEBUG_ERROR(DEBUG_SSL_EXAMPLE, (sbyte*)"SSL_DTLS_CLIENTEXAMPLE_main: isSSL= ", *((intBoolean*)isSSL));

	if (sslc_dtls_wrap_getArgs_called == 0) {
		SSL_DTLS_CLIENTEXAMPLE_getArgs(0,NULL); /* Initialize parameters to default values */
	}

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
	myPrintNL("Entering SSL_DTLS_WRAPPER_CLIENTEXAMPLE_main...");
	myPrintStringNL("sslc_dtls_wrap_ServerIpAddr: ", sslc_dtls_wrap_ServerIpAddr);
	myPrintIntNL("sslc_dtls_wrap_ServerPort: ", sslc_dtls_wrap_ServerPort);
	myPrintStringNL("sslc_dtls_wrap_ServerName: ", sslc_dtls_wrap_ServerName);
	myPrintStringNL("sslc_dtls_wrap_KeyStore: ", sslc_dtls_wrap_KeyStore);
	myPrintIntNL("sslc_dtls_wrap_DtlsVersion: ", sslc_dtls_wrap_DtlsVersion);
	myPrintStringNL("sslc_dtls_wrap_PageName: ", sslc_dtls_wrap_PageName);
	myPrintIntNL("sslc_dtls_wrap_isSSL: ", sslc_dtls_wrap_isSSL);
	myPrintStringNL("sslc_dtls_wrap_ServerCert: ", sslc_dtls_wrap_ServerCert);
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__
    myPrintStringNL("sslc_dtls_wrap_ClientCert: ", sslc_dtls_wrap_ClientCert);
    myPrintStringNL("sslc_dtls_wrap_ClientBlob: ", sslc_dtls_wrap_ClientBlob);
    myPrintIntNL("sslc_dtls_wrap_ClientCertCb: ", sslc_dtls_wrap_ClientCertCb);
#endif
#if (defined(__ENABLE_DIGICERT_TAP__))
    myPrintStringNL("sslc_dtls_tap_keySource: ", sslc_dtls_tap_keySource);
    myPrintStringNL("sslc_dtls_tap_configFile: ", sslc_dtls_tap_configFile);
#endif /* __ENABLE_DIGICERT_TAP__ */
#if (defined(__ENABLE_DIGICERT_TLS13__))
    myPrintStringNL("sslc_dtls_key_update: ", sslc_dtls_key_update);
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__))
    myPrintStringNL("sslc_dtls_new_ticket: ", sslc_dtls_new_ticket);
#if (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
    myPrintStringNL("sslc_dtls_early_data: ", sslc_dtls_early_data);
#endif
#endif
#endif /* __ENABLE_DIGICERT_TLS13__ */
#endif /* __ENABLE_DIGICERT_DEBUG_CONSOLE__ */

	char  bufPort[12];
	char  bufVersion[12];
    char  bufClientCertCb[12];
	if (sslc_dtls_wrap_isSSL)
	{
		ssl_getArgs(&bufPort[0]);
		SSL_CLIENTEXAMPLE_getArgs(SSL_NUM_ARGS, (char **)&ssl_args);
		SSL_CLIENTEXAMPLE_main(NULL);
	}
	else
	{

		dtls_getArgs(&bufPort[0], &bufVersion[0], &bufClientCertCb[0]);
		DTLS_CLIENTEXAMPLE_getArgs(DTLS_NUM_ARGS, (char **)&dtls_args);
		status = DTLS_CLIENTEXAMPLE_main(NULL);
	}
	SSL_DTLS_CLIENTEXAMPLE_uninitVariables();
	return status;
}

#endif /* __ENABLE_DIGICERT_EXAMPLES__ */
#endif /* defined(__ENABLE_DIGICERT_DTLS_CLIENT_EXAMPLE__) && !defined(__ENABLE_DIGICERT_DTLS_SERVER_EXAMPLE__) */
