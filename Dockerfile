# syntax=docker/dockerfile:1
FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/openverify ./cmd/openverify

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=builder /out/openverify /usr/local/bin/openverify
EXPOSE 8080
ENTRYPOINT ["openverify"]
CMD ["serve", "--addr", ":8080"]
