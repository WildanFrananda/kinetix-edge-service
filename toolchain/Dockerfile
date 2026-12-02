FROM openresty/openresty:1.31.9.1-1-alpine-fat@sha256:525a55b24a31ac0e523d92e01beb1f9229161ea9b564a3ea18997c3431fffb61

COPY bin/install-toolchain /opt/toolchain/install-toolchain

RUN sh /opt/toolchain/install-toolchain compiler http test \
    && rm -rf /root/.cache

WORKDIR /workspace
