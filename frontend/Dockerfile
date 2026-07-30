# HR, Finance and Bank portals.
#
# Built to static assets and served by nginx, which also reverse-proxies /api
# to the application API so the browser only ever talks to one origin. The
# bundle carries the SEAL WebAssembly module (~1.3 MB) rather than fetching it
# from a CDN, because the browser is where salary plaintext legitimately exists
# and a compromised CDN would sit inside that boundary.
FROM node:20-bookworm-slim AS build

# Empty by default: the production frontend calls /api on its own origin
# through the nginx proxy below. Override only for a split deployment.
ARG VITE_API_BASE_URL=""
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}

WORKDIR /app
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci || npm install

COPY frontend/ ./
RUN npm run build


FROM nginx:1.27-alpine

# nginx's own entrypoint renders every template in /etc/nginx/templates with
# envsubst at start-up, which is how PORT and API_UPSTREAM get filled in.
COPY --from=build /app/dist /usr/share/nginx/html
COPY frontend/nginx.conf.template /etc/nginx/templates/default.conf.template

#   PORT         - the platform decides which port we listen on
#   API_UPSTREAM - the API service's private address
ENV PORT=8080 \
    API_UPSTREAM=http://127.0.0.1:8001 \
    NGINX_ENVSUBST_OUTPUT_DIR=/etc/nginx/conf.d

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${PORT}/healthz" || exit 1
