# CodeToClarity Security Labs

Runnable companion implementations, cryptographic benchmarks, and HTTP security verification suites for CodeToClarity Security articles (`https://www.codetoclarity.in`).

## Labs Index

| ID | Topic | Subfolder | Live Article |
| :--- | :--- | :--- | :--- |
| 076 | API Key Authentication in ASP.NET Core: Hashing, Scoping & Storage | [`076-api-key-authentication`](./076-api-key-authentication) | [Read Guide](https://www.codetoclarity.in/read/api-key-authentication-management-aspnetcore) |

## Running Locally

```bash
cd <subfolder>
docker compose up -d --wait
dotnet test -c Release
```
