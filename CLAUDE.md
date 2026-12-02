# CLAUDE.md — PostgreSQL Module

## Overview

Native Mojo PostgreSQL client via libpq FFI. Same pattern as tls/ssl_wrapper.c: thin C shared library (`pg_wrapper.c` -> `libpg_wrapper.so`) re-exports libpq functions under `mojo_pg_*` names.

## Files

| File | Purpose |
|------|---------|
| `pg.mojo` | PgConnection + PgResult structs |
| `pg_wrapper.c` | C shim around libpq (13 functions) |
| `test_pg.mojo` | 20 integration tests, including `sslmode` over a real TLS connection |
| `gen_test_certs.sh` | Throwaway CA and localhost server certificate in `.pgcerts/` (git-ignored) for the SSL tests |
| `fake_nossl_server.py` | Port 15434 answering every SSLRequest with `N` (a server without SSL) |
| `build_and_run.sh` | Build helper (uses -Xlinker flags for mojo build + run) |

## Build & Run

```bash
pixi run test             # Auto-starts local PG on :15432 (SSL on, test CA), runs 20 tests
pixi run init-db          # Initialize .pgdata directory
pixi run start-db         # Start PostgreSQL server
pixi run stop-db          # Stop PostgreSQL server
pixi run compile-pg       # Compile libpg_wrapper.so
```

## API

```mojo
from pg import PgConnection, PgResult

var conn = PgConnection.connect("host=localhost port=15432 dbname=mydb")
var result = conn.exec("SELECT name, score FROM users ORDER BY score DESC")

for row in range(result.num_rows()):
    var name = result.get_value(row, 0)
    var score = result.get_value(row, 1)
    var is_null = result.is_null(row, 1)
    print(name + ": " + score)

result.clear()  # Free PGresult
conn.close()    # Close connection
```

## Key Design Decisions

- **SSL (`sslmode=require` / `verify-full`)**: the client sends an SSLRequest first and only starts the TLS handshake after the server answers `S`; `N` is an error, never a fall back to plain text. The certificate is always verified against `load_system_ca_bundle()` (`SSL_CERT_FILE` names a private CA; the test task sets it). Before 1.8.2 the handshake started with no SSLRequest, which no PostgreSQL server accepts (17+ would take it only with ALPN `postgresql`).
- **Port 15432** — avoids conflict with any system PostgreSQL on default 5432
- **Trust auth** — test DB uses local trust (no password needed)
- **C string reading** — uses `strlen` + `memcpy` + manual byte copy
- **All values as String** — matches libpq's PQgetvalue which always returns text
- **-Xlinker flags** — `build_and_run.sh` uses `-Xlinker -lpg_wrapper` (PATH-based c++ wrapper not used in Mojo 0.26+)

## Dependencies

- `libpq` from conda-forge (installed via pixi)
- `postgresql` from conda-forge (for test DB server)
- `mojo >=1.2.0`
