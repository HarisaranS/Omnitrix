# syntax=docker/dockerfile:1
FROM golang:1.26.12-bookworm AS build
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /out/omnitrix ./cmd/omnitrix && \
    CGO_ENABLED=0 go build -trimpath -o /out/omnitrix-verify-evidence ./cmd/omnitrix-verify-evidence && \
    CGO_ENABLED=0 go build -trimpath -o /out/defender-connector ./cmd/defender-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/cloudtrail-connector ./cmd/cloudtrail-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/qradar-connector ./cmd/qradar-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/vision-one-connector ./cmd/vision-one-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/servicenow-sir-connector ./cmd/servicenow-sir-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/qradar-soar-connector ./cmd/qradar-soar-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/splunk-soar-connector ./cmd/splunk-soar-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/cortex-xsoar-connector ./cmd/cortex-xsoar-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/cortex-xdr-connector ./cmd/cortex-xdr-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/sentinelone-connector ./cmd/sentinelone-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/falcon-connector ./cmd/falcon-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/misp-connector ./cmd/misp-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/sentinel-connector ./cmd/sentinel-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/siem-connector ./cmd/siem-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/okta-connector ./cmd/okta-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/google-workspace-connector ./cmd/google-workspace-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/m365-connector ./cmd/m365-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/entra-connector ./cmd/entra-connector && \
    CGO_ENABLED=0 go build -trimpath -o /out/syslog-gateway ./cmd/syslog-gateway && \
    CGO_ENABLED=0 go build -trimpath -o /out/audit-archive ./cmd/audit-archive

RUN mkdir -p /verifier && \
    GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /verifier/verify.wasm ./cmd/omnitrix-verify-browser && \
    cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" /verifier/wasm_exec.js

FROM node:22-bookworm-slim AS console
WORKDIR /build
COPY web/package*.json ./
RUN npm ci --no-audit --no-fund
COPY web/index.html web/verify.html web/tsconfig.json web/vite.config.mjs web/build-verifier-download.mjs ./
COPY web/src ./src
COPY web/public ./public
COPY --from=build /verifier/ ./public/offline-verifier/generated/
RUN npm run build:console

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/ /usr/local/bin/
COPY --from=console /build/dist /opt/omnitrix/web/dist
COPY rules /opt/omnitrix/rules
COPY cmd/omnitrix/attack-LICENSE.txt /opt/omnitrix/attack-LICENSE.txt
USER 65532:65532
WORKDIR /opt/omnitrix
ENTRYPOINT ["/usr/local/bin/omnitrix"]
