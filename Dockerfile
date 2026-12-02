FROM openresty/openresty:1.31.9.1-1-alpine-fat@sha256:525a55b24a31ac0e523d92e01beb1f9229161ea9b564a3ea18997c3431fffb61 AS build

COPY bin/install-toolchain /opt/toolchain/install-toolchain
RUN sh /opt/toolchain/install-toolchain compiler http

WORKDIR /src

COPY tlconfig.lua ./
COPY bin ./bin
COPY declarations ./declarations
COPY config ./config
COPY src ./src
RUN sh bin/build

FROM openresty/openresty:1.31.9.1-1-alpine@sha256:40b124f4e477efb8c67ea997c3eef3a9b1619eef3aa3f5c394d14b68e42b564d

ARG KINETIX_SERVICE_VERSION

RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 edge \
    && adduser -S -D -H -u 10001 -G edge edge \
    && mkdir -p /opt/edge/conf /opt/edge/logs /opt/edge/temp \
    && chown -R edge:edge /opt/edge/logs /opt/edge/temp

COPY --from=build \
    /usr/local/openresty/luajit/share/lua/5.1/resty/http.lua \
    /usr/local/openresty/luajit/share/lua/5.1/resty/http_connect.lua \
    /usr/local/openresty/luajit/share/lua/5.1/resty/http_headers.lua \
    /usr/local/openresty/site/lualib/resty/
COPY --from=build /src/build/lua /opt/edge/lua
COPY nginx/nginx.conf /opt/edge/conf/nginx.conf

ENV KINETIX_SERVICE_VERSION=$KINETIX_SERVICE_VERSION

USER edge

EXPOSE 8080 9145

STOPSIGNAL SIGQUIT

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/health/ready"]

ENTRYPOINT ["/usr/local/openresty/bin/openresty", "-p", "/opt/edge/", "-c", "conf/nginx.conf"]
