FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends tor curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY torrc /etc/tor/torrc
USER debian-tor
EXPOSE 9050
HEALTHCHECK --interval=60s --timeout=30s --start-period=120s --retries=3 \
  CMD curl -sf --max-time 25 --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip | grep -q '"IsTor":true'
CMD ["tor", "-f", "/etc/tor/torrc"]
