# 多阶段极简构建：纯静态单二进制，无需任何系统动态库
FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY deploy ./deploy
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/bluegate ./cmd/bluegate

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /out/bluegate /app/bluegate
COPY deploy/nginx-sidecar.conf /app/deploy/nginx-sidecar.conf
VOLUME ["/data"]
EXPOSE 8080 9090
ENTRYPOINT ["/app/bluegate"]
CMD ["--listen", ":8080", "--admin", ":9090", "--data-dir", "/data"]
