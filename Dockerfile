FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY index.html vite.config.js ./
COPY public ./public
COPY src ./src
RUN npm run build

FROM node:22-alpine
WORKDIR /app
ENV HOST=0.0.0.0 PORT=8080 NODE_ENV=production
COPY --from=build /app/dist ./dist
COPY package.json server.js ./
COPY functions ./functions
COPY src/proxy-url.js src/proxy-response.js ./src/
USER node
EXPOSE 8080
CMD ["node", "server.js"]
