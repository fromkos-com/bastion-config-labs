# No default on purpose: build.sh passes RP_IMAGE from agent.env. Without it the
# build stops here instead of using an outdated agent.
ARG RP_IMAGE
FROM ${RP_IMAGE} AS sidecar

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev zip
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release
RUN mkdir /out \
 && cp target/release/bootstrap-app /out/bootstrap-app \
 && cp /dev/null /out/bootstrap \
 && printf '%s\n' '#!/bin/sh' \
      'exec "${LAMBDA_TASK_ROOT}/rp-sidecar" pg-client -- "${LAMBDA_TASK_ROOT}/bootstrap-app"' \
      > /out/bootstrap \
 && chmod 755 /out/bootstrap /out/bootstrap-app
COPY --from=sidecar /bastion/rp-sidecar /out/rp-sidecar
RUN chmod 755 /out/rp-sidecar \
 && cd /out \
 && zip -9 /function.zip bootstrap bootstrap-app rp-sidecar

FROM scratch
COPY --from=build /function.zip /function.zip
