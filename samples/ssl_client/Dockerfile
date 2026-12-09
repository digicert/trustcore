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

RUN --mount=type=bind,source=keystore,target=/tmp/host-keystore,readonly \
    set -eu; \
    mkdir -p /opt/trustcore/keystore; \
    found=false; \
    for certificate in /tmp/host-keystore/*.der; do \
        [ -f "$certificate" ] || continue; \
        name=$(basename "$certificate"); \
        case "$name" in Client*|client*) continue ;; esac; \
        if openssl x509 -inform DER -in "$certificate" -noout >/dev/null 2>&1; then \
            install -m 0444 "$certificate" "/opt/trustcore/keystore/$name"; \
            found=true; \
        fi; \
    done; \
    if [ "$found" = false ]; then \
        echo 'No server DER certificates found in build-context keystore' >&2; \
        exit 1; \
    fi

RUN ln -s /opt/trustcore/source/samples /samples

WORKDIR ${TRUSTCORE_ROOT}

EXPOSE 1440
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
    cmake -DBUILD_SAMPLES=ON -B build -S .; \
    cmake --build build; \
    cd /opt/trustcore; \
    exec \"$@\"", "--"]
CMD ["/samples/bin/ssl_client"]
