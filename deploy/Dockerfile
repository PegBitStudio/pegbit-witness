# ==============================================================================
# PegBit Witness™ — Sovereign Enterprise Container Image
# Multi-stage, minimal, rootless container for air-gapped / GovCloud deployment.
# ==============================================================================

FROM node:24-alpine AS runner

WORKDIR /app

# Run as non-root user for enterprise container security compliance
RUN addgroup -S witness && adduser -S witness -G witness

# Create persistent evidence storage directory
RUN mkdir -p /data/witness && chown -R witness:witness /data/witness

# Copy application sources
COPY package.json tsconfig.json ./
COPY src/ ./src/

USER witness

ENV NODE_ENV=production
ENV PORT=8080
ENV STORE_PATH=/data/witness/evidence.jsonl
ENV UPSTREAM_URL=https://api.openai.com

EXPOSE 8080

VOLUME ["/data/witness"]

# Run Witness Proxy Gateway with strip-types native runner
ENTRYPOINT ["node", "--experimental-strip-types", "src/cli.ts", "proxy"]
CMD ["--port", "8080", "--upstream", "https://api.openai.com", "--store", "/data/witness/evidence.jsonl"]
