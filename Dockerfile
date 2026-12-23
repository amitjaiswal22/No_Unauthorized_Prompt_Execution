FROM golang:1.23-alpine AS builder
WORKDIR /app
COPY go.mod main.go policy.json ./
COPY static ./static
RUN go build -o nope .

FROM alpine:3.20
WORKDIR /app
COPY --from=builder /app/nope .
ENV PORT=8080
EXPOSE 8080
CMD ["./nope"]
