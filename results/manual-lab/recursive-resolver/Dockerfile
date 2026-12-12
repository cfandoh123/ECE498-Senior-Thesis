FROM ubuntu:26.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates libgcc-s1 \
    && rm -rf /var/lib/apt/lists/*

COPY hickory-dns /usr/local/bin/hickory-dns

ENTRYPOINT ["/usr/local/bin/hickory-dns"]