# NetGuard in a container: the CLI plus the web dashboard.
#
#   docker build -t netguard .
#   docker run --rm -p 127.0.0.1:8000:8000 -v netguard-data:/data netguard
#
# Scanning the LAN needs the host's network: on Linux add `--network host`.
# See the "Docker" section of the README.

# Stage 1: build the React dashboard. Node is only needed here, not in the final image.
FROM node:22-slim AS dashboard
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
# Writes the built files to /app/src/netguard/web/dist (see vite.config.ts).
RUN npm run build

# Stage 2: the Python package with the built dashboard inside it.
FROM python:3.13-slim

# `ping` for device discovery; the ARP cache is read from /proc/net/arp.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
COPY --from=dashboard /app/src/netguard/web/dist/ src/netguard/web/dist/
RUN pip install --no-cache-dir ".[web]" && rm -rf /app

# Run as a normal user, and keep the database in a volume so it survives restarts.
RUN useradd --create-home --uid 1000 netguard \
    && mkdir /data && chown netguard:netguard /data
USER netguard
ENV NETGUARD_HOME=/data
VOLUME /data
WORKDIR /data

EXPOSE 8000
ENTRYPOINT ["netguard"]
# Inside a container the server must listen on all interfaces to be reachable
# through `-p`; publish it on 127.0.0.1 only, as shown above.
CMD ["serve", "--host", "0.0.0.0"]
