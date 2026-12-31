FROM node:22-alpine

WORKDIR /app

ENV NODE_ENV=production
ENV PORT=80
ENV DATA_DIR=/data

COPY package.json ./
COPY server ./server
COPY public ./public

RUN mkdir -p /data/uploads

VOLUME ["/data"]
EXPOSE 80

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1/health | grep -q 'Patitas Mojadas Formosa' || exit 1

CMD ["node", "server/index.js"]
