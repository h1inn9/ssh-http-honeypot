FROM golang:alpine AS builder

WORKDIR /app

# Cache dependencies
COPY go.mod go.sum* ./
RUN go mod download

# Copy source code và biên dịch
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /app/backend ./cmd/backend

# Runtime image nhỏ gọn
FROM alpine:3.20

WORKDIR /app

# Cài đặt ca-certificates nếu cần kết nối HTTPS
RUN apk --no-cache add ca-certificates

COPY --from=builder /app/backend /app/backend
COPY internal/dashboard/templates/ /app/internal/dashboard/templates/

EXPOSE 9090

ENTRYPOINT ["/app/backend"]

