FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-venv \
    nmap \
    whois \
    whatweb \
    curl \
    dnsutils \
    default-mysql-client \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app/METATRON
COPY METATRON/ /app/METATRON/

RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && if [ -f requirements.txt ]; then /opt/venv/bin/pip install --no-cache-dir -r requirements.txt; fi

ENV PATH="/opt/venv/bin:${PATH}"

CMD ["sleep", "infinity"]