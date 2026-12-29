# Companion Code: API Key Authentication in ASP.NET Core

Runnable ASP.NET Core 9 Minimal API, PostgreSQL 17 EF Core persistence, Redis L1/L2 caching + Pub/Sub revocation, constant-time BenchmarkDotNet proofs, and integration tests for [API Key Authentication in ASP.NET Core: Hashing, Scoping & Storage](https://www.codetoclarity.in/read/api-key-authentication-management-aspnetcore).

## Concept-to-File Map

| Article Section | Implementation | Verification |
| :--- | :--- | :--- |
| Anatomical Token (`cc_live_` + Entropy + CRC32) | [`CodeToClarityApiKeyGenerator.cs`](src/CodeToClarity.ApiKeyAuth/Security/CodeToClarityApiKeyGenerator.cs) | `ApiKeyPipelineTests.cs` |
| Constant-Time Hash Comparison (`FixedTimeEquals`) | [`ConstantTimeVerifier.cs`](src/CodeToClarity.ApiKeyAuth/Security/ConstantTimeVerifier.cs) | [`TimingComparisonBenchmark.cs`](src/CodeToClarity.ApiKeyAuth.Benchmarks/TimingComparisonBenchmark.cs) |
| EF Core Schema (`api_keys`, unique hash index) | [`ApiKeyDbContext.cs`](src/CodeToClarity.ApiKeyAuth/Persistence/ApiKeyDbContext.cs) | `ApiKeyPipelineTests.cs` |
| L1 + Redis Cache & Pub/Sub Revocation | [`CodeToClarityApiKeyCache.cs`](src/CodeToClarity.ApiKeyAuth/Caching/CodeToClarityApiKeyCache.cs) | `ApiKeyPipelineTests.cs` + `--e2e` |
| ASP.NET Core `AuthenticationHandler` & Scopes | [`ApiKeyAuthenticationHandler.cs`](src/CodeToClarity.ApiKeyAuth/Authentication/ApiKeyAuthenticationHandler.cs), [`ScopeRequirement.cs`](src/CodeToClarity.ApiKeyAuth/Authorization/ScopeRequirement.cs) | `ApiKeyPipelineTests.cs` + `requests.http` |

## Prerequisites

- .NET 9.0 SDK or later
- Docker & Docker Compose (`postgres:17-alpine`, `redis:7-alpine`)

## Verify & Run

```bash
docker compose up -d --wait
dotnet build -c Release
dotnet test -c Release
dotnet run --project src/CodeToClarity.ApiKeyAuth.Benchmarks -c Release -- --summary
dotnet run --project src/CodeToClarity.ApiKeyAuth -c Release -- --e2e
```
