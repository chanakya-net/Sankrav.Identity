# Base images pinned by digest to match IntelliBill reproducible build policy.
FROM mcr.microsoft.com/dotnet/sdk:11.0@sha256:6a14ece77c00a311b43289dd63ba7ae5aec70242374648fb9c32e629a1434f7d AS build
WORKDIR /app

COPY ["global.json", ".editorconfig", "./"]
COPY ["src/backend/Directory.Build.props", "src/backend/Directory.Build.targets", "src/backend/Directory.Packages.props", "src/backend/"]
COPY ["scripts/quality/SourceSizeAnalyzer.cs", "scripts/quality/"]
COPY ["src/backend/shared/Sankrav.Identity.Contracts/Sankrav.Identity.Contracts.csproj", "src/backend/shared/Sankrav.Identity.Contracts/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Domain/Sankrav.Identity.Domain.csproj", "src/backend/sankrav-identity/Sankrav.Identity.Domain/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Application/Sankrav.Identity.Application.csproj", "src/backend/sankrav-identity/Sankrav.Identity.Application/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Infrastructure/Sankrav.Identity.Infrastructure.csproj", "src/backend/sankrav-identity/Sankrav.Identity.Infrastructure/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Host/Sankrav.Identity.Host.csproj", "src/backend/sankrav-identity/Sankrav.Identity.Host/"]

RUN dotnet restore "src/backend/sankrav-identity/Sankrav.Identity.Host/Sankrav.Identity.Host.csproj"

COPY ["src/backend/shared/Sankrav.Identity.Contracts/", "src/backend/shared/Sankrav.Identity.Contracts/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Domain/", "src/backend/sankrav-identity/Sankrav.Identity.Domain/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Application/", "src/backend/sankrav-identity/Sankrav.Identity.Application/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Infrastructure/", "src/backend/sankrav-identity/Sankrav.Identity.Infrastructure/"]
COPY ["src/backend/sankrav-identity/Sankrav.Identity.Host/", "src/backend/sankrav-identity/Sankrav.Identity.Host/"]

ENV RunAnalyzers=false
WORKDIR /app/src/backend/sankrav-identity/Sankrav.Identity.Host
RUN ASPNETCORE_ENVIRONMENT=Development \
    ConnectionStrings__IdentityDb="Host=localhost;Database=codegen_only;Username=codegen;Password=codegen" \
    dotnet run --no-launch-profile --no-restore -c Release -- codegen write \
    && dotnet publish "Sankrav.Identity.Host.csproj" \
        --no-restore -c Release -o /app/publish -p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:11.0@sha256:ec42ae2b180bd5ac1bb71d9aa746edacde13428a75ebc4d859917742a63edc30 AS runtime
WORKDIR /app

RUN rm -f /usr/bin/pebble \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        libc6 libc-bin libc-gconv-modules-extra passwd login.defs libgssapi-krb5-2 curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /host-secrets \
    && chown $APP_UID:$APP_UID /host-secrets

COPY --from=build /app/publish .

ENV ASPNETCORE_ENVIRONMENT=Production \
    Accounts__BreachFile=/app/blocked-passwords.sha256 \
    ASPNETCORE_HTTP_PORTS=8080 \
    DOTNET_GCConserveMemory=5 \
    DOTNET_GCRetainVM=0 \
    DOTNET_TieredPGO=0

EXPOSE 8080
USER $APP_UID
ENTRYPOINT ["dotnet", "Sankrav.Identity.Host.dll"]
