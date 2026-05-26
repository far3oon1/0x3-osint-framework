# Multi-stage Dockerfile for 0x3 OSINT Framework
FROM python:3.12-slim as builder

WORKDIR /build
COPY pyproject.toml .
RUN pip install --no-cache-dir build && python -m build --wheel

# Runtime stage
FROM python:3.12-slim as runtime

# Install Tor and dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    tor \
    torsocks \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN useradd -m -s /bin/bash osint

WORKDIR /app
COPY --from=builder /build/dist/*.whl .
RUN pip install --no-cache-dir *.whl && rm *.whl

# Copy config
COPY config/default.yaml /app/config/default.yaml

# Setup Tor
RUN mkdir -p /var/lib/tor /etc/tor && \
    chown -R osint:osint /var/lib/tor

COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

USER osint

EXPOSE 8443

ENTRYPOINT ["/entrypoint.sh"]
CMD ["cli"]
