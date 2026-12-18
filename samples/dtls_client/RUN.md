### 1. Client (non-default arguments)

```bash
export LD_LIBRARY_PATH=lib/:$LD_LIBRARY_PATH
./samples/bin/dtls_client -ssl_dtls_ip ${DTLS_SERVER_IP} -ssl_dtls_port ${DTLS_SERVER_PORT} -ssl_dtls_servername ${DTLS_SERVER_NAME} -ssl_dtls_certpath ${DTLS_CERT_PATH} -ssl_dtls_ca_cert ${DTLS_CA_CERT}
```
