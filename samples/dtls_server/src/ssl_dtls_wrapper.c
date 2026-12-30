/*
 * ssl_dtls_wrapper.c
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

#if defined(__ENABLE_DIGICERT_DTLS_SERVER_EXAMPLE__) && !defined(__ENABLE_DIGICERT_DTLS_CLIENT_EXAMPLE__)
#if defined(__ENABLE_DIGICERT_EXAMPLES__) || defined(__ENABLE_DIGICERT_BIN_EXAMPLES__)

#include "../common/mtypes.h"
#include "../common/mdefs.h"
#include "../common/merrors.h"
#include "../common/mrtos.h"
#include "../common/mudp.h"
#include "../common/mocana.h"
#include "../common/mstdlib.h"
#include "../common/debug_console.h"
#include "../ssl/ssl.h"

#include <stdio.h>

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
#define DEFAULT_KEYSTORE_DIRECTORY 	 	 "./keystore"
//#define SSLS_DTLS_WRAP_DEF_PORT        SSL_DEFAULT_TCPIP_PORT
#define SSLS_DTLS_WRAP_DEF_PORT          (1440)
#define SSLS_DTLS_WRAP_DEF_KEYSTORE      DEFAULT_KEYSTORE_DIRECTORY
#define SSLS_DTLS_WRAP_DEF_ISSSL	     (0)
#define SSLS_DTLS_WRAP_DEF_SERVERNAME    "webapptap.securitydemos.net"

#if (defined(__ENABLE_DIGICERT_ECC__))
#define SSLS_DTLS_WRAP_DEF_SERVERCERT    "ECCCertCA384.der"
#define SSLS_DTLS_WRAP_DEF_TRUSTCERT     "ClientECCCertCA384.der"
#if (defined(__ENABLE_DIGICERT_PEM_DER_PRIVATE_KEY__))
#define SSLS_DTLS_WRAP_DEF_SERVERBLOB    "ECCCertCA384Key.pem"
#else
#define SSLS_DTLS_WRAP_DEF_SERVERBLOB    "ECCCertCA384Key.dat"
#endif
#else
#define SSLS_DTLS_WRAP_DEF_SERVERCERT    "RSACertCA.der"
#define SSLS_DTLS_WRAP_DEF_SERVERBLOB    "RSACertCAKey.dat"
#define SSLS_DTLS_WRAP_DEF_TRUSTCERT     "ClientRSACert.der"
#endif

#ifdef __ENABLE_DIGICERT_TAP__
#include "../common/tpm2_path.h"
#define DEF_TAP_KEYSOURCE           "TPM2"
#endif /* __ENABLE_DIGICERT_TAP__ */

/*------------------------------------------------------------------*/
/* Parameters filled in from args (or elsewhere)                    */
/*------------------------------------------------------------------*/
static unsigned short  ssls_dtls_wrap_ServerPort     = SSLS_DTLS_WRAP_DEF_PORT;
static char * 		   ssls_dtls_wrap_ServerName     = NULL;
static char * 		   ssls_dtls_wrap_KeyStore       = NULL;
static unsigned short  ssls_dtls_wrap_isSSL		     = SSLS_DTLS_WRAP_DEF_ISSSL;
static char * 		   ssls_dtls_wrap_ServerCert     = NULL;
static char * 		   ssls_dtls_wrap_ServerBlob     = NULL;
static char * 		   ssls_dtls_wrap_ServerCaCert   = NULL;
static intBoolean      ssls_dtls_wrap_getArgs_called = 0;
static char *          ssls_dtls_resumption          = NULL;

#if (defined(__ENABLE_DIGICERT_TAP__))
static char *                        ssl_dtls_tap_configFile      = NULL;
static sbyte *                       ssl_dtls_tap_keySource       = NULL;
static ubyte2                        ssls_TapProvider             = 0;

static TAP_EntityCredentialList     *g_pTapEntityCred             = NULL;
static TAP_CredentialList           *g_pTapKeyCred                = NULL;
static TAP_ModuleList g_moduleList                                = { 0 };

#endif /* __ENABLE_DIGICERT_TAP__ */
#if (defined(__ENABLE_DIGICERT_TLS13__))
static char *                   ssls_dtls_key_update      = NULL;
static char *                   ssls_dtls_post_auth       = NULL;
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__)) && (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
static char *                   ssls_dtls_max_early_data  = NULL;
/* static char *                   ssls_dtls_recv_early_data = NULL; */
#endif
#endif

/*------------------------------------------------------------------*/
/* Forward Declarations                                             */
/*------------------------------------------------------------------*/

extern sbyte4 SSL_EXAMPLE_getArgs(int argc, char *argv[]);
extern int SSL_EXAMPLE_main(void* dummy);
extern sbyte4 DTLS_EXAMPLE_getArgs(int argc, char *argv[]);
extern int DTLS_EXAMPLE_main(void* dummy);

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

#ifdef __ENABLE_DIGICERT_TLS13__
#if defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
#define WRAPPER_NUM_ARGS 25
#else
#define WRAPPER_NUM_ARGS 23
#endif
#else
#define WRAPPER_NUM_ARGS 19
#endif

static char * ssl_args[WRAPPER_NUM_ARGS] =
{
		"SSL_SERVER_ASYNC_EXAMPLE",
		"-ssl_port", "1440",
		"-ssl_servername", "ssltest.mocana.com",
		"-ssl_certpath", "./keystore/"
};

static char * dtls_args[WRAPPER_NUM_ARGS] =
{
		"SSL_DTLS_SERVER_EXAMPLE",
		"-dtls_s_port", "1440",
		"-dtls_s_servername", "ssltest.mocana.com",
		"-dtls_s_certpath", "./keystore/",
		"-dtls_s_server_cert", "RSACertCA.der",
		"-dtls_s_server_keyblob", "RSACertCAKey.dat",
		"-dtls_s_server_cacert", "ClientRSACert.der",
        "-dtls_s_tap_keysource", "TPM2",
        "-dtls_s_tap_config_file", TPM2_CONFIGURATION_FILE,
        "-dtls_s_resumption","0"
#ifdef __ENABLE_DIGICERT_TLS13__
        ,"-dtls_s_key_update","0",
        "-dtls_s_post_auth","0"
#if defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
        ,"-dtls_s_max_early_data_size","0"
		/* ,"-dtls_s_recv_early_data_size", "0" */
#endif
#endif
};

/*------------------------------------------------------------------*/

static void
ssl_getArgs(char* port)
{
	int i = 0;
	char  bufPort[14];
	for (i = 0; i < WRAPPER_NUM_ARGS; i++) {
		if(i == 2)
		{
			snprintf(port, sizeof(port), "%d", ssls_dtls_wrap_ServerPort);
			ssl_args[i] = port;
		}
		if(i == 4) ssl_args[i] = ssls_dtls_wrap_ServerName;
		if(i == 6) ssl_args[i] = ssls_dtls_wrap_KeyStore;
	}

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
//	for (i = 0; i < WRAPPER_NUM_ARGS; i++) {
//		myPrintInt("DBG:: ssl_args[", i);
//		myPrintStringNL("]= ", ssl_args[i]);
//	}
#endif
}

static void
dtls_getArgs(char* port, char* version)
{
	int i = 0;
	char  bufPort[14];
	for (i = 0; i < WRAPPER_NUM_ARGS; i++) {
		if(i == 2)
		{
			snprintf(port, 6, "%d", ssls_dtls_wrap_ServerPort);
			dtls_args[i] = port;
		}
		if(i == 4) dtls_args[i] = ssls_dtls_wrap_ServerName;
		if(i == 6) dtls_args[i] = ssls_dtls_wrap_KeyStore;
		if(i == 8) dtls_args[i] = ssls_dtls_wrap_ServerCert;
		if(i == 10) dtls_args[i] = ssls_dtls_wrap_ServerBlob;
		if(i == 12) dtls_args[i] = ssls_dtls_wrap_ServerCaCert;
#ifdef __ENABLE_DIGICERT_TAP__
        if(i == 14) dtls_args[i] = ssl_dtls_tap_keySource;
        if(i == 16) dtls_args[i] = ssl_dtls_tap_configFile;
#endif
        if(i == 18) dtls_args[i] = ssls_dtls_resumption;
#if (defined(__ENABLE_DIGICERT_TLS13__))
        if(i == 20) dtls_args[i] = ssls_dtls_key_update;
        if(i == 22) dtls_args[i] = ssls_dtls_post_auth;
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__)) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
        if(i == 24) dtls_args[i] = ssls_dtls_max_early_data;
		/* if (i == 22) dtls_args[i] = ssls_dtls_recv_early_data; */
#endif
#endif
	}

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
	for (i = 0; i < WRAPPER_NUM_ARGS; i++) {
		myPrintInt("dtls_args[", i);
		myPrintStringNL("]= ", dtls_args[i]);
	}
#endif
}

static void
setWrapperStringParameter(char** param, char* value)
{
	*param = MALLOC((DIGI_STRLEN((const sbyte *)value))+1);
	DIGI_MEMCPY(*param, value, DIGI_STRLEN((const sbyte *)value));
	(*param)[DIGI_STRLEN((const sbyte *)value)] = '\0';
}


/*------------------------------------------------------------------*/

static void
SSL_DTLS_WRAPPER_EXAMPLE_displayHelp(char *prog)
{

        (void) printf(" Usage: %s\n", prog);
        (void) printf(" <options>\n");
        (void) printf("  options:\n");
        (void) printf("    -ssl_dtls_port           <udp port>                specifies the server port\n");
        (void) printf("    -ssl_dtls_servername     <server name>             specifies the server name\n");
        (void) printf("    -ssl_dtls_certpath       <path to files>           specifies the directory path to the cert files\n");
        (void) printf("    -ssl_dtls_server_cert    <server cert name>        specifies the name of the server cert\n");
        (void) printf("    -ssl_dtls_server_keyblob <server key blob name>    specifies the name of the server keyblob file\n");
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__
        (void) printf("    -ssl_dtls_server_cacert  <CA cert name>            specifies the name of the ca cert\n");
#endif
#if (defined(__ENABLE_DIGICERT_TAP__))
        (void) printf("    -ssl_dtls_tap_keysource      <TPM2|TPM1.2|PKCS11>  key source\n");
        (void) printf("    -ssl_dtls_tap_config_file    <tap_config_file>     TAP config file\n");
#endif /* __ENABLE_DIGICERT_TAP__ */
#ifdef __ENABLE_DIGICERT_TLS13__
        (void) printf("    -ssl_dtls_key_update       <2|1|0>      1 to initiate key update. 2 if expecting key update, 0 otherwise. \n");
        (void) printf("    -ssl_dtls_post_auth        <1|0>        1 to specify post-handshake client authentication is expected.\n");
#endif
#if (defined(__ENABLE_DIGICERT_TLS13__)) && (defined(__ENABLE_DIGICERT_TLS13_PSK__)) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
        (void) printf("    -ssl_dtls_max_early_data_size    <size>            Max size allowed for early data\n");
#endif
        (void) printf("\n");
} /* SSL_DTLS_WRAPPER_EXAMPLE_displayHelp */


/*------------------------------------------------------------------*/

extern sbyte4
SSL_DTLS_WRAPPER_EXAMPLE_getArgs(int argc, char *argv[])
{
	sbyte4 status = 0;
	int i;
	char *temp;

	int portSet=0, serverNameSet=0, keyStoreSet=0, isSslSet=0, serverCertSet=0, serverBlobSet=0, serverCaCertSet=0;
#if (defined(__ENABLE_DIGICERT_TAP__))
    int tapConfigFileSet = 0;
    int keySourceSet=0;
#endif /* __ENABLE_DIGICERT_TAP__ */

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
	myPrintIntNL("Argc= ", argc);
	for (i = 0; i < argc; i++) {
		myPrintInt("Argv[", i);
		myPrintStringNL("]= ", argv[i]);
	}
#endif
        if ((2 <= argc) && ('?' == argv[1][0]))
        {
           SSL_DTLS_WRAPPER_EXAMPLE_displayHelp(argv[0]);
           return -1;
        } 

	ssls_dtls_wrap_getArgs_called++;
	for (i = 1; i < argc; i++)
	{
		if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_port") == 0)
		{
			if (++i < argc)
			{
				temp = argv[i];
				ssls_dtls_wrap_ServerPort = (unsigned short) DIGI_ATOL((const sbyte *)temp,NULL);
				portSet = 1;
			}
			continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_servername") == 0)
		{
			{
				if (++i < argc)
				{
					setWrapperStringParameter(&ssls_dtls_wrap_ServerName, argv[i]);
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
					setWrapperStringParameter(&ssls_dtls_wrap_KeyStore, argv[i]);
					keyStoreSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_isSSL") == 0)
		{
			if (++i < argc)
			{
				temp = argv[i];
				ssls_dtls_wrap_isSSL = (unsigned short) DIGI_ATOL((const sbyte *)temp, NULL);
				isSslSet = 1;
			}
			continue;
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_server_cert") == 0)
		{
			{
				if (++i < argc)
				{
					setWrapperStringParameter(&ssls_dtls_wrap_ServerCert, argv[i]);
					serverCertSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_server_keyblob") == 0)
		{
			{
				if (++i < argc)
				{
					setWrapperStringParameter(&ssls_dtls_wrap_ServerBlob, argv[i]);
					serverBlobSet = 1;
				}
				continue;
			}
		}
		else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_server_cacert") == 0)
		{
			{
				if (++i < argc)
				{
					setWrapperStringParameter(&ssls_dtls_wrap_ServerCaCert, argv[i]);
					serverCaCertSet = 1;
				}
				continue;
			}
		}
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_resumption") == 0)
        {
            {
                if (++i < argc)
                {
                    setWrapperStringParameter(&ssls_dtls_resumption, argv[i]);
                }
                continue;
            }
        }
#if (defined(__ENABLE_DIGICERT_TAP__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_tap_keysource") == 0)
        {
            if (++i < argc)
            {
                setWrapperStringParameter((char**)&ssl_dtls_tap_keySource, argv[i]);
                keySourceSet = 1;
            }
            continue;
        }
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_tap_config_file") == 0)
        {
            {
                if (++i < argc)
                {
                    setWrapperStringParameter(&ssl_dtls_tap_configFile, argv[i]);
                    tapConfigFileSet = 1;
                }
                continue;
            }
        }
#endif /* __ENABLE_DIGICERT_TAP__ */
#if (defined(__ENABLE_DIGICERT_TLS13__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_key_update") == 0)
        {
            {
                if (++i < argc)
                {
                    setWrapperStringParameter(&ssls_dtls_key_update, argv[i]);
                }
                continue;
            }
        }
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_post_auth") == 0)
        {
            {
                if (++i < argc)
                {
                    setWrapperStringParameter(&ssls_dtls_post_auth, argv[i]);
                }
                continue;
            }
        }
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__)) && (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
        else if (DIGI_STRCMP((const sbyte *)argv[i], (const sbyte *)"-ssl_dtls_max_early_data_size") == 0)
        {
            {
                if (++i < argc)
                {
                    setWrapperStringParameter(&ssls_dtls_max_early_data, argv[i]);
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
		ssls_dtls_wrap_ServerPort = SSLS_DTLS_WRAP_DEF_PORT;
	}
	if (!serverNameSet)
	{
		setWrapperStringParameter(&ssls_dtls_wrap_ServerName, SSLS_DTLS_WRAP_DEF_SERVERNAME);
	}
	if (!keyStoreSet)
	{
		setWrapperStringParameter(&ssls_dtls_wrap_KeyStore, SSLS_DTLS_WRAP_DEF_KEYSTORE);
	}
	if (!isSslSet)
	{
		ssls_dtls_wrap_isSSL = SSLS_DTLS_WRAP_DEF_ISSSL;
	}
	if (!serverCertSet)
	{
		setWrapperStringParameter(&ssls_dtls_wrap_ServerCert, SSLS_DTLS_WRAP_DEF_SERVERCERT);
	}
	if (!serverBlobSet)
	{
		setWrapperStringParameter(&ssls_dtls_wrap_ServerBlob, SSLS_DTLS_WRAP_DEF_SERVERBLOB);
	}
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__
	if (!serverCaCertSet)
	{
		setWrapperStringParameter(&ssls_dtls_wrap_ServerCaCert, SSLS_DTLS_WRAP_DEF_TRUSTCERT);
	}
#endif
#if (defined(__ENABLE_DIGICERT_TAP__))
    if (!keySourceSet)
    {
        setWrapperStringParameter((char**)&ssl_dtls_tap_keySource, DEF_TAP_KEYSOURCE);
    }
    if (!tapConfigFileSet)
    {
        setWrapperStringParameter(&ssl_dtls_tap_configFile, TPM2_CONFIGURATION_FILE);
    }
    if(DIGI_STRCMP((const sbyte *)ssl_dtls_tap_keySource, (const sbyte *)"TPM2") == 0)
    {
        ssls_TapProvider = TAP_PROVIDER_TPM2;
    }
    else if(DIGI_STRCMP((const sbyte *)ssl_dtls_tap_keySource, (const sbyte *)"PKCS11") == 0)
    {
        ssls_TapProvider = TAP_PROVIDER_PKCS11;
    }
    else
    {
        status = ERR_TAP_NO_PROVIDERS_AVAILABLE;
    }
#endif /* __ENABLE_DIGICERT_TAP__ */
	if (NULL == ssls_dtls_resumption)
	{
        setWrapperStringParameter(&ssls_dtls_resumption, "0");
	}
#if (defined(__ENABLE_DIGICERT_TLS13__))
	if (NULL == ssls_dtls_key_update)
	{
        setWrapperStringParameter(&ssls_dtls_key_update, "0");
	}
	if (NULL == ssls_dtls_post_auth)
	{
        setWrapperStringParameter(&ssls_dtls_post_auth, "0");
	}
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__)) && (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
    if (NULL == ssls_dtls_max_early_data)
	{
        setWrapperStringParameter(&ssls_dtls_max_early_data, "0");
	}
#endif
#endif
	return status;
}

extern int
SSL_DTLS_EXAMPLE_main(void* isSSL)
{
    DEBUG_ERROR(DEBUG_SSL_EXAMPLE, "SSL_DTLS_EXAMPLE: isSSL= ", *((intBoolean*)isSSL));

	if (ssls_dtls_wrap_getArgs_called == 0) {
		SSL_DTLS_WRAPPER_EXAMPLE_getArgs(0,NULL); /* Initialize parameters to default values */
	}

#ifdef __ENABLE_DIGICERT_DEBUG_CONSOLE__
	myPrintNL("Entering SSL_DTLS_EXAMPLE_main...");
	myPrintIntNL("ssls_dtls_wrap_ServerPort: ", ssls_dtls_wrap_ServerPort);
	myPrintStringNL("ssls_dtls_wrap_ServerName: ", ssls_dtls_wrap_ServerName);
	myPrintStringNL("ssls_dtls_wrap_KeyStore: ", ssls_dtls_wrap_KeyStore);
	myPrintIntNL("ssls_dtls_wrap_isSSL: ", ssls_dtls_wrap_isSSL);
	myPrintStringNL("ssls_dtls_wrap_ServerCert: ", ssls_dtls_wrap_ServerCert);
	myPrintStringNL("ssls_dtls_wrap_ServerBlob: ", ssls_dtls_wrap_ServerBlob);
#ifdef __ENABLE_DIGICERT_SSL_MUTUAL_AUTH_SUPPORT__
	myPrintStringNL("ssls_dtls_wrap_ServerCaCert: ", ssls_dtls_wrap_ServerCaCert);
#endif
#if (defined(__ENABLE_DIGICERT_TAP__))
    myPrintStringNL("ssl_dtls_tap_keySource: ", ssl_dtls_tap_keySource);
    myPrintStringNL("ssl_dtls_tap_configFile: ", ssl_dtls_tap_configFile);
#endif /* __ENABLE_DIGICERT_TAP__ */
    myPrintStringNL("ssl_dtls_resumption: ", ssls_dtls_resumption);
#if (defined(__ENABLE_DIGICERT_TLS13__))
    myPrintStringNL("ssl_dtls_key_update: ", ssls_dtls_key_update);
    myPrintStringNL("ssls_dtls_post_auth: ", ssls_dtls_post_auth);
#if (defined(__ENABLE_DIGICERT_TLS13_PSK__)) && (defined(__ENABLE_DIGICERT_TLS13_0RTT__))
    myPrintStringNL("ssl_dtls_max_early_data_size: ", ssls_dtls_max_early_data);
#endif
#endif
#endif

	char  bufPort[14];
	char  bufVersion[14];
	if (ssls_dtls_wrap_isSSL)
	{
		ssl_getArgs(&bufPort[0]);
		SSL_EXAMPLE_getArgs(WRAPPER_NUM_ARGS, (char **)&ssl_args);
		SSL_EXAMPLE_main(NULL);
	}
	else
	{
		dtls_getArgs(&bufPort[0], &bufVersion[0]);
		DTLS_EXAMPLE_getArgs(WRAPPER_NUM_ARGS, (char **)&dtls_args);
		DTLS_EXAMPLE_main(NULL);
	}

	if (NULL != ssls_dtls_wrap_ServerName)
		FREE(ssls_dtls_wrap_ServerName);

	if (NULL != ssls_dtls_wrap_KeyStore)
		FREE(ssls_dtls_wrap_KeyStore);

	if (NULL != ssls_dtls_wrap_ServerCert)
		FREE(ssls_dtls_wrap_ServerCert);

	if (NULL != ssls_dtls_wrap_ServerBlob)
		FREE(ssls_dtls_wrap_ServerBlob);

	if (NULL != ssls_dtls_wrap_ServerCaCert)
		FREE(ssls_dtls_wrap_ServerCaCert);

#if (defined(__ENABLE_DIGICERT_TAP__))
	if (NULL != ssl_dtls_tap_keySource)
		FREE(ssl_dtls_tap_keySource);

	if (NULL != ssl_dtls_tap_configFile)
		FREE(ssl_dtls_tap_configFile);
#endif
	if (NULL != ssls_dtls_resumption)
        FREE(ssls_dtls_resumption);
#if (defined(__ENABLE_DIGICERT_TLS13__))
	if (NULL != ssls_dtls_key_update)
        FREE(ssls_dtls_key_update);

	if (NULL !=ssls_dtls_post_auth)
        FREE(ssls_dtls_post_auth);
#if defined(__ENABLE_DIGICERT_TLS13_PSK__) && defined(__ENABLE_DIGICERT_TLS13_0RTT__)
    if (NULL != ssls_dtls_max_early_data)
	    FREE(ssls_dtls_max_early_data);
#endif
#endif

    return 0;
}

#endif /* __ENABLE_DIGICERT_EXAMPLES__ */
#endif /* defined(__ENABLE_DIGICERT_SSL_ASYNC_SERVER_API__) && !defined(__ENABLE_DIGICERT_SSL_ASYNC_CLIENT_API__) */
