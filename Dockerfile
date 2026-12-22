FROM golang:1.27-bookworm AS build
WORKDIR /app
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
COPY vendor ./vendor
COPY relay ./relay
RUN go build -mod=vendor -trimpath -ldflags="-s -w" -o /out/relay ./relay

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/relay /relay
EXPOSE 8080
ENTRYPOINT ["/relay"]
