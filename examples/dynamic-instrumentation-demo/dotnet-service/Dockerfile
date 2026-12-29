FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60 AS builder

WORKDIR /src
COPY *.csproj *.cs ./
RUN dotnet publish -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0-alpine@sha256:9dd98219c969bce690111b002347724bbcb903c4604ec3bd09b452ed640b816a

WORKDIR /app
COPY --from=builder /app/ ./
USER app
EXPOSE 18091
ENTRYPOINT ["dotnet", "Delivery.dll"]
