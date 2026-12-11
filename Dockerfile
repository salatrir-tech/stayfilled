FROM node:20-alpine

WORKDIR /app
ENV NODE_ENV=production

COPY package.json ./
COPY server.js keep.js demo.html index.html ./

EXPOSE 8080
CMD ["node", "server.js"]
