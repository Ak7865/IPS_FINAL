FROM golang:1.27.2 AS discovery-source-build

WORKDIR /src/discovery
COPY go.mod ./
RUN go mod download
COPY *.go ./
ARG TARGETARCH=amd64
RUN --mount=type=cache,target=/root/.cache/go-build go test -v -timeout 90s ./...
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false \
    -o /discovery-integrated .

FROM alpine:3.20

WORKDIR /app
RUN apk add --no-cache ca-certificates tzdata curl

COPY --from=discovery-source-build /discovery-integrated /app/discovery
COPY discovery /app/discovery-preintegration
COPY web/ /app/web/

RUN chmod +x /app/discovery /app/discovery-preintegration

EXPOSE 8090
ENV PORT=8090

HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
  CMD curl -f http://localhost:8090/api/summary || exit 1

CMD ["./discovery"]
