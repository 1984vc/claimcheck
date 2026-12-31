FROM node:26-bookworm-slim AS web
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json VERSION ./
COPY agent ./agent
COPY public ./public
COPY assets ./assets
COPY web ./web
COPY scripts/build-web.mjs scripts/export-static.ts ./scripts/
RUN node scripts/build-web.mjs

FROM golang:1.27.5-bookworm AS build
ARG VERSION=0.0.0-dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
WORKDIR /app
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
COPY vendor ./vendor
COPY cmd ./cmd
COPY internal ./internal
COPY web/embed.go ./web/embed.go
COPY --from=web /app/web/dist ./web/dist
RUN go build -mod=vendor -trimpath \
    -ldflags="-s -w -X claimcheck/internal/version.Version=${VERSION} -X claimcheck/internal/version.Commit=${COMMIT} -X claimcheck/internal/version.BuildDate=${BUILD_DATE}" \
    -o /out/claimcheck ./cmd/claimcheck

FROM gcr.io/distroless/static-debian12:nonroot
ARG VERSION=0.0.0-dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
LABEL org.opencontainers.image.title="Claimcheck Relay" \
      org.opencontainers.image.description="Claimcheck data-plane relay (no vault keys or database access)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/1984vc/claimcheck"
COPY --from=build /out/claimcheck /claimcheck
EXPOSE 8080
ENV CLAIMCHECK_ROLE=relay
ENTRYPOINT ["/claimcheck"]
