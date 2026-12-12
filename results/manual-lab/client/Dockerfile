FROM ubuntu:26.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       bind9-dnsutils curl certbot openssl \
    && rm -rf /var/lib/apt/lists/*

CMD ["sleep", "infinity"]