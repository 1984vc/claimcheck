FROM node:24-bookworm-slim AS web
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
COPY public ./public
COPY assets ./assets
COPY web ./web
COPY scripts/build-web.mjs scripts/export-static.ts ./scripts/
RUN node scripts/build-web.mjs

FROM golang:1.27-bookworm AS build
WORKDIR /app
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
COPY vendor ./vendor
COPY cmd ./cmd
COPY internal ./internal
COPY web/embed.go ./web/embed.go
COPY --from=web /app/web/dist ./web/dist
RUN go build -mod=vendor -trimpath -ldflags="-s -w" -o /out/claimcheck ./cmd/claimcheck

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/claimcheck /claimcheck
EXPOSE 8080
ENV CLAIMCHECK_ROLE=relay
ENTRYPOINT ["/claimcheck"]
