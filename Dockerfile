FROM oven/bun:1.3-slim
WORKDIR /app
COPY package.json index.ts dashboard.html ./
ENV NODE_ENV=production
USER bun
EXPOSE 8080
CMD ["bun", "index.ts"]
