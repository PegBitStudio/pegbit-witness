# ==============================================================================
# PegBit Witness — server image
# Dashboard + API (3001) and guarded, fail-closed model gateway (8080).
# Rootless, minimal, evidence on a volume.
# ==============================================================================

FROM node:24-alpine

# Set by the release workflow; shown by `witness version`, the console and /api/status.
ARG WITNESS_VERSION=""
ARG WITNESS_COMMIT=""
LABEL org.opencontainers.image.title="PegBit Witness" \
      org.opencontainers.image.description="Records, guards and proves AI agent actions" \
      org.opencontainers.image.vendor="PegBit Technologies LTD" \
      org.opencontainers.image.source="https://github.com/PegBitStudio/pegbit-witness" \
      org.opencontainers.image.version="${WITNESS_VERSION}" \
      org.opencontainers.image.revision="${WITNESS_COMMIT}"

WORKDIR /app

# Run as a non-root user
RUN addgroup -S witness && adduser -S witness -G witness \
 && mkdir -p /data/witness /etc/witness \
 && chown -R witness:witness /data/witness

COPY package.json package-lock.json LICENSE NOTICE ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

COPY src/ ./src/
COPY dist/ ./dist/
# `witness init` puts this script in the folder it writes.
COPY deploy/update-witness.sh ./deploy/update-witness.sh
# The demo policy (a fictional bank) is kept OUT of the default path. It is used only when WITNESS_TRIAL_POLICY=1.
# Real deployments mount their own policy at /etc/witness/policy.json; without one the server stops and says so.
COPY examples/demo/policy.json /app/examples/demo/policy.json

USER witness
ENV NODE_ENV=production \
    WITNESS_VERSION=${WITNESS_VERSION} \
    WITNESS_COMMIT=${WITNESS_COMMIT}

EXPOSE 3001 8080
VOLUME ["/data/witness"]

HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:3001/api/health || exit 1

ENTRYPOINT ["node", "--experimental-strip-types", "src/cli.ts", "serve", "--host", "0.0.0.0", "--data", "/data/witness", "--dashboard", "/app/dist"]
CMD ["--policy", "/etc/witness/policy.json", "--port", "3001", "--proxy-port", "8080", "--upstream", "https://api.anthropic.com"]
