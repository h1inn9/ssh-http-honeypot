FROM golang:alpine AS builder

WORKDIR /app

# Cache dependencies
COPY go.mod go.sum* ./
RUN go mod download

# Copy source code và biên dịch
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /app/ssh-honeypot ./cmd/ssh-honeypot

# Runtime image nhỏ gọn
FROM alpine:3.20

WORKDIR /app

RUN apk --no-cache add ca-certificates

COPY --from=builder /app/ssh-honeypot /app/ssh-honeypot

EXPOSE 2222

ENTRYPOINT ["/app/ssh-honeypot"]

