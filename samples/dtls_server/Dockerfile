ARG UBUNTU_VERSION=22.04
FROM ubuntu:${UBUNTU_VERSION}

ENV DEBIAN_FRONTEND=noninteractive
ENV TRUSTCORE_ROOT=/opt/trustcore
ENV LD_LIBRARY_PATH=/opt/trustcore/source/lib

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    cmake \
    git \
    openssl \
    python3 \
    && rm -rf /var/lib/apt/lists/*

RUN ln -s /opt/trustcore/source/samples /samples

WORKDIR ${TRUSTCORE_ROOT}

EXPOSE 1440/udp
ENTRYPOINT ["/bin/sh", "-ec", "\
    rm -rf /opt/trustcore/source; \
    git clone https://github.com/digicert/trustcore.git /opt/trustcore/source; \
    cd /opt/trustcore/source; \
    if [ -n \"${TRUSTCORE_REF:-}\" ]; then \
        case \"$TRUSTCORE_REF\" in -*) echo 'Invalid TRUSTCORE_REF' >&2; exit 1 ;; esac; \
        case \"$TRUSTCORE_REF\" in \
            refs/heads/*) ref=refs/remotes/origin/${TRUSTCORE_REF#refs/heads/} ;; \
            refs/*) ref=$TRUSTCORE_REF ;; \
            *) \
                if git show-ref --verify --quiet \"refs/remotes/origin/$TRUSTCORE_REF\"; then \
                    ref=refs/remotes/origin/$TRUSTCORE_REF; \
                elif git show-ref --verify --quiet \"refs/tags/$TRUSTCORE_REF\"; then \
                    ref=refs/tags/$TRUSTCORE_REF; \
                else \
                    ref=$TRUSTCORE_REF; \
                fi ;; \
        esac; \
        if ! commit=$(git rev-parse --verify --quiet --end-of-options \"${ref}^{commit}\"); then \
            git fetch origin \"$TRUSTCORE_REF\"; \
            commit=$(git rev-parse --verify 'FETCH_HEAD^{commit}'); \
        fi; \
        git checkout --detach \"$commit\"; \
    fi; \
    printf 'TrustCore commit: %s\\n' \"$(git rev-parse HEAD)\"; \
    mkdir -p /opt/trustcore/keystore; \
    if [ ! -f /opt/trustcore/keystore/dtls_cert.der ]; then \
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
            -keyout /opt/trustcore/keystore/dtls_key.pem -out /opt/trustcore/keystore/dtls_cert.pem \
            -days 30 -subj /CN=webapptap.securitydemos.net \
            -addext basicConstraints=critical,CA:TRUE \
            -addext keyUsage=critical,digitalSignature,keyCertSign,cRLSign; \
        openssl x509 -in /opt/trustcore/keystore/dtls_cert.pem -outform DER -out /opt/trustcore/keystore/dtls_cert.der; \
    fi; \
    cmake -DBUILD_SAMPLES=ON -DENABLE_DTLS=ON -B build -S .; \
    cmake --build build; \
    cd /opt/trustcore; \
    exec \"$@\"", "--"]
CMD ["/samples/bin/dtls_server", "-ssl_dtls_certpath", "/opt/trustcore/keystore", "-ssl_dtls_server_cert", "dtls_cert.der", "-ssl_dtls_server_keyblob", "dtls_key.pem"]