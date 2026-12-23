FROM golang:1.23-alpine AS builder
WORKDIR /app
COPY go.mod main.go ./
RUN go build -o ai-guardian .

FROM alpine:3.20
WORKDIR /app
COPY --from=builder /app/ai-guardian .
COPY policy.json .
COPY static ./static
ENV PORT=8080
EXPOSE 8080
CMD ["./ai-guardian"]
