FROM golang:1.26-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /app/backend ./cmd/backend

FROM alpine:3.20

WORKDIR /app

RUN apk --no-cache add ca-certificates \
    && addgroup -S -g 10001 appgroup \
    && adduser -S -u 10001 -G appgroup appuser

COPY --from=builder --chown=appuser:appgroup /app/backend /app/backend
COPY --chown=appuser:appgroup internal/dashboard/templates/ /app/internal/dashboard/templates/

USER appuser

EXPOSE 9090

ENTRYPOINT ["/app/backend"]
