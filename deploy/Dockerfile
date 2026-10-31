# ==============================================================================
# PegBit Witness — server image
# Dashboard + API (3001) and guarded, fail-closed model gateway (8080).
# Rootless, minimal, evidence on a volume.
# ==============================================================================

FROM node:24-alpine

WORKDIR /app

# Run as a non-root user
RUN addgroup -S witness && adduser -S witness -G witness \
 && mkdir -p /data/witness /etc/witness \
 && chown -R witness:witness /data/witness

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

COPY src/ ./src/
COPY dist/ ./dist/
# Default policy; mount your own at /etc/witness/policy.json
COPY examples/demo/policy.json /etc/witness/policy.json

USER witness
ENV NODE_ENV=production

EXPOSE 3001 8080
VOLUME ["/data/witness"]

HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:3001/api/status || exit 1

ENTRYPOINT ["node", "--experimental-strip-types", "src/cli.ts", "serve", "--host", "0.0.0.0", "--data", "/data/witness", "--dashboard", "/app/dist"]
CMD ["--policy", "/etc/witness/policy.json", "--port", "3001", "--proxy-port", "8080", "--upstream", "https://api.anthropic.com"]
