FROM openresty/openresty:1.31.9.1-2-alpine-fat@sha256:b261b945bfd1dd006ea0c2a996653d00d5d43bbc0feefd6e3e87ea700e838f4d

COPY bin/install-toolchain /opt/toolchain/install-toolchain

RUN sh /opt/toolchain/install-toolchain compiler http test \
    && rm -rf /root/.cache

WORKDIR /workspace
