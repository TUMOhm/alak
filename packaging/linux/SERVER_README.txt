TUM-OpenSIEM Server (Standalone Linux x64)
============================================

Recommended Deployment:
  For production and most installations, use Docker Compose instead of
  this archive:
    docker compose up -d

Bare-Metal Prerequisites (Linux x64):
  1. .NET 10 ASP.NET Core Runtime (`aspnetcore-runtime-10.0`)
  2. `libicu` (required for globalization/calendar formatting)

Run:
  chmod +x Tum.Siem.Server
  ./Tum.Siem.Server
