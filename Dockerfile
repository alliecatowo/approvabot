FROM node:24-bookworm-slim
WORKDIR /opt/approvabot
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && node node_modules/@anthropic-ai/claude-code/install.cjs && npm cache clean --force
COPY portable ./portable
USER node
ENTRYPOINT ["node", "portable/run.mjs"]
