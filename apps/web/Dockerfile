# syntax=docker/dockerfile:1
FROM node:22-alpine AS build

ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /srv/web

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY . .
RUN npm run build

FROM node:22-alpine

ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 PORT=3000
WORKDIR /srv/web

COPY --from=build /srv/web/.next/standalone ./
COPY --from=build /srv/web/.next/static ./.next/static
COPY --from=build /srv/web/public ./public

USER node
EXPOSE 3000
CMD ["node", "server.js"]
