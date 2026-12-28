FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nsd knot unbound bind9-utils bind9-dnsutils jq procps time \
 && rm -rf /var/lib/apt/lists/*
