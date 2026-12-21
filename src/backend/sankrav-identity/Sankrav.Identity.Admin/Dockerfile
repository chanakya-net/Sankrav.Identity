# Base images pinned by digest to match IntelliBill reproducible build policy.
FROM oven/bun:1.4.5@sha256:3aa040e5445efa09d75bb428a64ba50db13e2b3ac9b6b0c7f145615f62b2ee18 AS bun
FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS web
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
WORKDIR /web
COPY ["src/frontend/package.json", "src/frontend/bun.lock", "./"]
COPY src/frontend/identity-admin/package.json identity-admin/
COPY src/frontend/shared/ui/package.json shared/ui/
RUN bun install --frozen-lockfile --ignore-scripts
COPY src/frontend/ ./
RUN bun run build && test -z "$(find identity-admin/dist/browser -name '*.map' -print -quit)"

FROM mcr.microsoft.com/dotnet/sdk:11.0@sha256:6a14ece77c00a311b43289dd63ba7ae5aec70242374648fb9c32e629a1434f7d AS build
WORKDIR /app

COPY ["global.json", ".editorconfig", "./"]
COPY ["src/backend/Directory.Build.props", "src/backend/Directory.Build.targets", "src/backend/Directory.Packages.props", "src/backend/"]
COPY ["scripts/quality/SourceSizeAnalyzer.cs", "scripts/quality/"]
COPY ["src/backend/shared/Sankrav.Identity.Contracts/Sankrav.Identity.Contracts.csproj", "src/backend/shared/Sankrav.Identity.Contracts/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Domain/Sankrav.Identity.Domain.csproj", "src/backend/sankrav-identity/Sankrav.Identity.Domain/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Application/Sankrav.Identity.Application.csproj", "src/backend/sankrav-identity/Sankrav.Identity.Application/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Infrastructure/Sankrav.Identity.Infrastructure.csproj", "src/backend/sankrav-identity/Sankrav.Identity.Infrastructure/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Admin/Sankrav.Identity.Admin.csproj", "src/backend/sankrav-identity/Sankrav.Identity.Admin/"]

RUN dotnet restore "src/backend/sankrav-identity/Sankrav.Identity.Admin/Sankrav.Identity.Admin.csproj"

COPY ["src/backend/shared/Sankrav.Identity.Contracts/", "src/backend/shared/Sankrav.Identity.Contracts/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Domain/", "src/backend/sankrav-identity/Sankrav.Identity.Domain/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Application/", "src/backend/sankrav-identity/Sankrav.Identity.Application/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Infrastructure/", "src/backend/sankrav-identity/Sankrav.Identity.Infrastructure/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Admin/", "src/backend/sankrav-identity/Sankrav.Identity.Admin/"]

WORKDIR /app/src/backend/sankrav-identity/Sankrav.Identity.Admin
RUN dotnet publish "Sankrav.Identity.Admin.csproj" --no-restore -c Release -o /app/publish -p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:11.0@sha256:ec42ae2b180bd5ac1bb71d9aa746edacde13428a75ebc4d859917742a63edc30 AS runtime
WORKDIR /app

RUN rm -f /usr/bin/pebble \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        libc6 libc-bin libc-gconv-modules-extra passwd login.defs libgssapi-krb5-2 curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /operator-keys \
    && chown $APP_UID:$APP_UID /operator-keys

COPY --from=build /app/publish .
COPY --from=web /web/identity-admin/dist/browser/ /app/wwwroot/
RUN test -s /app/wwwroot/index.html && grep -q __CSP_NONCE__ /app/wwwroot/index.html

ENV ASPNETCORE_ENVIRONMENT=Production \
    ASPNETCORE_HTTPS_PORTS=8443 \
    DOTNET_GCConserveMemory=5 \
    DOTNET_GCRetainVM=0 \
    DOTNET_TieredPGO=0

EXPOSE 8443
USER $APP_UID
ENTRYPOINT ["dotnet", "Sankrav.Identity.Admin.dll"]
