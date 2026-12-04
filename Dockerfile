# syntax=docker/dockerfile:1

FROM golang:1.24-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    llvm \
    libbpf-dev \
    linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY go.mod ./
COPY bpf/ ./bpf/
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN go mod tidy && go test ./...

# Compile the sk_lookup eBPF program to ELF bytecode.
RUN clang -O2 -g -target bpf -Wall -Werror \
    -I/usr/include/$(uname -m)-linux-gnu \
    -c bpf/djinn.bpf.c -o /djinn.bpf.o

# Build a static Go binary.
RUN CGO_ENABLED=0 go build -o /djinn ./cmd/djinn

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    openssh-client \
    iproute2 \
    netcat-openbsd \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /run/sshd /usr/local/lib/djinn /root/.ssh && \
    echo 'root:demo-real-pass' | chpasswd && \
    sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config && \
    sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config && \
    echo "REAL_PRODUCTION_HOST_NOT_MICROVERSE" > /etc/real-host-marker

COPY --from=builder /djinn /usr/local/bin/djinn
COPY --from=builder /djinn.bpf.o /usr/local/lib/djinn/djinn.bpf.o
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
