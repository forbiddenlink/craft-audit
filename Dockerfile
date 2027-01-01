# craft-audit in a container: mount the Craft project at /project.
#   docker build -t craft-audit .
#   docker run --rm -v "$PWD:/project:ro" craft-audit audit /project
# PHP and Composer are included so the Composer audit and validate checks run.

FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS build
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY tsconfig.json ./
COPY src ./src
RUN pnpm run build && pnpm prune --prod --ignore-scripts

FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
RUN apt-get update \
  && apt-get install -y --no-install-recommends php-cli php-mbstring php-xml php-curl php-zip unzip git ca-certificates \
  && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY --from=composer:2@sha256:e9b7acaf51666397cca0df2e570b7e1bf01a3bb8154737244025b6e215baaa0e /usr/bin/composer /usr/local/bin/composer
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json craft-audit.config.schema.json ./
COPY data ./data
# The mounted project is usually owned by another user; let git read it.
RUN git config --system --add safe.directory '*'
USER node
WORKDIR /project
ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["--help"]
