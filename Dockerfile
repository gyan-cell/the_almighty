# ── build ────────────────────────────────────────────────────────────────────
FROM golang:1.26-bookworm AS build
WORKDIR /src
# gcc + headers for the cgo sqlite driver
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -o /out/almighty ./cmd/api

# ── runtime ──────────────────────────────────────────────────────────────────
FROM debian:bookworm-slim
# chromium powers DOM XSS + the JS-render crawler; ca-certs for HTTPS targets
RUN apt-get update && apt-get install -y --no-install-recommends \
      chromium ca-certificates fonts-liberation \
    && rm -rf /var/lib/apt/lists/*
ENV CHROME_BIN=/usr/bin/chromium
WORKDIR /app
COPY --from=build /out/almighty /app/almighty
# Non-root for safer headless Chrome
RUN useradd -m -u 10001 scanner && chown -R scanner /app
USER scanner
EXPOSE 8082
ENTRYPOINT ["/app/almighty"]
