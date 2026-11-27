FROM redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe

RUN apk add --no-cache --upgrade "libcrypto3>=3.5.9-r1" "libssl3>=3.5.9-r1" "zlib>=1.4-r0"
USER redis
