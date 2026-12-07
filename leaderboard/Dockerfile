FROM golang:1.25-bookworm AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/djinn-leaderboard .

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/djinn-leaderboard /usr/local/bin/djinn-leaderboard

VOLUME ["/data/pb_data"]
EXPOSE 8090

ENTRYPOINT ["/usr/local/bin/djinn-leaderboard"]
CMD ["serve", "--http=0.0.0.0:8090", "--dir=/data/pb_data"]
