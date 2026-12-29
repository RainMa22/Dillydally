# Dillydally

A configurable HTTP/HTTPS server with automatic SSL certificate renewal and a pluggable handler extension system.

## Features

- **HTTP/HTTPS serving** — virtual-thread-per-task executor for high concurrency
- **Automatic SSL** — self-signed or ACME (Let's Encrypt) certificates with renewal
- **Configurable handler layout** — assign handlers to URL paths via JSON
- **Built-in handlers** — static file serving, client-side rendering (SPA), path redirect, protocol redirect
- **Extensible** — load custom handlers from external JARs at runtime

## Quick Start

### Requirements

- JDK 21+
- Gradle 9.7.+

### Build & Run

```bash
./gradlew run
```

First run generates `config/config.json` with defaults. Edit it, then run again.

### Build a Fat JAR

```bash
./gradlew shadowJar
```

Output: `app/build/libs/app-all.jar`

## Configuration

All configuration lives in `config/config.json`. The server writes defaults on first run. 

see [USAGE.md](./USAGE.md).

## Testing

### Unit Tests (Java-only)

Runs offline with no external dependencies:

```bash
./gradlew test
```

### Integration Tests (Pebble ACME)

Exercises the full ACME issuance and ARI renewal lifecycle against a local Pebble test server. Requires **Go** (version specified in [testing/pebble/go.mod](./testing/pebble/go.mod)), which Gradle uses to automatically install the pinned Pebble binary before running tests:

```bash
./gradlew integrationTest
```

Ensure the following `localhost` ports are free before running integration tests:
- `8082` — local HTTP-01 challenge server
- `14000` — Pebble ACME API
- `15000` — Pebble management API

## License

See [LICENSE](./LICENSE)
