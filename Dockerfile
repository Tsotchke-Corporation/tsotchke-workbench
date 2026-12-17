FROM node:22-bookworm-slim
WORKDIR /app
COPY package.json server.js ./
COPY bin ./bin
COPY src ./src
COPY public ./public
COPY examples ./examples
ENV NODE_ENV=production
EXPOSE 3000
CMD ["node", "server.js"]
