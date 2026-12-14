FROM golang:1.26-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /app/ssh-honeypot ./cmd/ssh-honeypot

FROM alpine:3.20

WORKDIR /app

RUN apk --no-cache add ca-certificates \
    && addgroup -S -g 10001 appgroup \
    && adduser -S -u 10001 -G appgroup appuser \
    && mkdir -p /app/data \
    && chown -R appuser:appgroup /app

COPY --from=builder --chown=appuser:appgroup /app/ssh-honeypot /app/ssh-honeypot

USER appuser

EXPOSE 2222

ENTRYPOINT ["/app/ssh-honeypot"]
