# Build the actual TypeScript Lambda ZIP. rp-sidecar is an exec wrapper around
# Lambda's managed Node runtime: it prepares /tmp mTLS state once per execution
# environment, then the runtime handles any number of warm invocations.
# No default on purpose: build.sh passes RP_IMAGE from agent.env. Without it the
# build stops here instead of using an outdated agent.
ARG RP_IMAGE
FROM ${RP_IMAGE} AS sidecar

FROM node:22-alpine AS build
RUN apk add --no-cache zip
WORKDIR /src
COPY package*.json tsconfig.json ./
RUN npm ci
COPY src ./src
RUN npm run typecheck && npm run build
COPY --from=sidecar /bastion/rp-sidecar /out/rp-sidecar
RUN printf '%s\n' \
      '#!/bin/sh' \
      'exec "${LAMBDA_TASK_ROOT}/rp-sidecar" pg-client -- "$@"' \
      > /out/rp-wrapper \
    && chmod 0755 /out/rp-sidecar /out/rp-wrapper \
    && cd dist \
    && zip -q -X /out/function.zip index.js \
    && cd /out \
    && zip -q -X function.zip rp-sidecar rp-wrapper

FROM scratch
COPY --from=build /out/function.zip /function.zip
