# Supply a reviewed, digest-pinned Python 3.12 image at build time.
ARG PYTHON_IMAGE
FROM node:22-bookworm-slim@sha256:48e4b67d85f87bd551df43704e24d252f56cc5f8e9718841aace50f19948f0f9 AS javascript
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY dashboard/package.json dashboard/package-lock.json ./dashboard/
RUN cd dashboard && npm ci --ignore-scripts --no-audit --no-fund
COPY dashboard ./dashboard
RUN cd dashboard && npm run build

FROM ${PYTHON_IMAGE}
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AGENTGUARD_REPO_ROOT=/app AGENTGUARD_STORAGE=/data
COPY requirements.lock pyproject.toml ./
COPY platform ./platform
RUN pip install --no-cache-dir -r requirements.lock && pip install --no-deps --no-build-isolation .
COPY --from=javascript /usr/local/bin/node /usr/local/bin/node
COPY --from=javascript /app/node_modules ./node_modules
COPY --from=javascript /app/dashboard/dist ./dashboard/dist
COPY package.json package-lock.json ./
COPY src ./src
COPY scripts/core-bridge.mjs ./scripts/core-bridge.mjs
COPY policies ./policies
RUN mkdir -p /data && chown 2101:2100 /data && chmod 2770 /data
USER 2101:2100
CMD ["uvicorn", "agentguard_core.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
