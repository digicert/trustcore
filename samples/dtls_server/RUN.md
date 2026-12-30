### 1. Server (non-default arguments)

```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/dtls_server -ssl_dtls_port ${DTLS_SERVER_PORT} -ssl_dtls_servername ${DTLS_SERVER_NAME} -ssl_dtls_certpath ${DTLS_CERT_PATH} -ssl_dtls_server_cert ${DTLS_SERVER_CERT} -ssl_dtls_server_keyblob ${DTLS_SERVER_KEYBLOB}
```
