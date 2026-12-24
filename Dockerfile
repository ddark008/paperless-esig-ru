ARG PAPERLESS_IMAGE=ghcr.io/paperless-ngx/paperless-ngx:3.6.3
FROM ${PAPERLESS_IMAGE} AS runtime
USER root
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && apt-get install -y --no-install-recommends openssl libssl3t64 && \
    rm -rf /var/lib/apt/lists/*

FROM runtime AS gost
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake git libssl-dev
RUN git clone https://github.com/gost-engine/engine.git /tmp/gost && \
    git -C /tmp/gost checkout 09fdd535fae018815651f34af6462fc280c3002e && \
    git -C /tmp/gost submodule update --init --recursive && \
    cmake -S /tmp/gost -B /tmp/gost-build -DOPENSSL_ROOT_DIR=/usr \
      -DOPENSSL_INCLUDE_DIR=/usr/include \
      -DOPENSSL_CRYPTO_LIBRARY=/usr/lib/$(gcc -dumpmachine)/libcrypto.so.3 \
      -DOPENSSL_SSL_LIBRARY=/usr/lib/$(gcc -dumpmachine)/libssl.so.3 \
      -DOPENSSL_ENGINES_DIR=/usr/lib/$(gcc -dumpmachine)/engines-3 \
      -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_BUILD_TYPE=Release -DGOST_BUILD_PROVIDER=OFF -DGOST_BUILD_ENGINE=ON && \
    cmake --build /tmp/gost-build -j2 && \
    cmake --install /tmp/gost-build && \
    mkdir -p /out && cp /usr/lib/$(gcc -dumpmachine)/engines-3/gost.so /out/gost.so

FROM runtime
COPY --from=gost /out/gost.so /tmp/esig-gost.so
COPY pyproject.toml README.md LICENSE /tmp/esig/
COPY src /tmp/esig/src
RUN install -m 755 /tmp/esig-gost.so "$(openssl version -e | cut -d '"' -f2)/gost.so" && \
    uv pip install --system --no-python-downloads /tmp/esig && \
    rm -rf /tmp/esig /tmp/esig-gost.so
COPY docker/rootfs/ /
ENV PAPERLESS_APPS=paperless_esig
