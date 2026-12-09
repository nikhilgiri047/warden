FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY static ./static
RUN mkdir -p /data
ENV WARDEN_DATA_DIR=/data
EXPOSE 8040
CMD ["node", "src/cli.js", "serve", "--port", "8040"]
