# Parallel solve server

`cf-server` is an HTTP wrapper around the V8 cfsolve engine. It is intended for one host serving
multiple independent solve requests without sharing cookies, seeds, identities, browser state, or
V8 isolates.

## Why solves are independent

Every request gets:

- its own OS thread (16 MiB stack), V8 isolate and synthetic browser environment;
- its own identity, machine state, cookie jar, seed and challenge session;
- a fresh HTTP connection pool and TLS session;
- a concurrency permit from `CF_CONCURRENCY`, so one request cannot starve the others. A
  `/solve-many` batch acquires one permit per concurrent job (up to its `concurrency`), so the cap
  holds for batches too.

The only shared resource is the immutable V8 snapshot/runtime and the network runtime. There is no
shared cookie jar or mutable session between requests. A request that fails, times out, or is
cancelled does not affect another request.

## Build

```sh
cargo build --release --bin cf-server
```

The first build compiles V8 and BoringSSL and is slow (allow 10–30 minutes). Prebuilt artifacts for
macOS, Windows and Linux are produced by `.github/workflows/build.yml`.

## Run

```sh
CF_LISTEN=127.0.0.1:8080 CF_CONCURRENCY=4 ./target/release/cf-server
```

- `CF_LISTEN` — listen address, default `127.0.0.1:8080`.
- `CF_CONCURRENCY` — maximum simultaneous solves, default available CPU parallelism.

Each solve runs in a blocking worker; the HTTP accept loop stays responsive. When the semaphore is
full, new solve requests get `429` instead of queueing without a bound.

Limits: request bodies up to 1 MiB, `wait` clamped to 1–300 seconds, at most 64 jobs per
`/solve-many`, and a 30 second timeout for reading a request.

## HTTP API

### `GET /health`

```json
{"ok": true, "solver": "cfsolve-v8"}
```

### `POST /solve`

Request:

```json
{
  "url": "https://gitlab.com/users/sign_in",
  "wait": 40,
  "clearance_only": true,
  "proxy": "socks5h://127.0.0.1:1080",
  "country": "VN",
  "seed": 123456789,
  "synthetic": false,
  "include_body": false,
  "turnstile": false,
  "sitekey": null,
  "action": null,
  "cdata": null
}
```

Only `url` is required. `wait` is seconds, default 20 (clamped to 1–300). `clearance_only` stops
as soon as `cf_clearance` is available, which is the useful mode for an API. `include_body` and
`response_headers` are opt-in to keep responses small.

For a Turnstile widget, set `turnstile: true` (page mode) or pass `sitekey` (plus optional
`action` / `cdata`) to serve a one-widget page at `url`; the response then carries `turnstile`
instead of a clearance cookie:

```json
{"url": "https://dashboard.nonecap.com/signup", "sitekey": "0x4AAAAAADkESu5VN02iaX-3", "wait": 40}
```

Response:

```json
{
  "ok": true,
  "cleared": true,
  "status": 0,
  "verdict": "passed",
  "elapsed_ms": 4863,
  "cookies": [{"name": "cf_clearance", "value": "..."}],
  "cookie_header": "cf_clearance=...",
  "headers": [["user-agent", "..."], ["accept", "..."]],
  "user_agent": "...",
  "exit": {"address": "...", "country": "VN", "colo": "HKG"},
  "fingerprint": {"machine": "mac", "chrome": "159", "tls": "Chrome 149 (BoringSSL)"}
}
```

Reuse the returned `headers`, `user_agent` and the same egress IP for follow-up HTTP requests.
`cf_clearance` is bound to the exit IP and user agent. Do not mix cookies from different solves.

### `POST /solve-many`

```json
{
  "concurrency": 2,
  "jobs": [
    {"url": "https://gitlab.com/users/sign_in", "wait": 40},
    {"url": "https://gitlab.com/users/sign_in", "wait": 40}
  ]
}
```

Runs a bounded batch and returns `{"ok":true,"results":[...]}` in input order. Each job is still
independent; `concurrency` only controls how many run simultaneously. The batch acquires one
concurrency permit per concurrent job, so it never exceeds `CF_CONCURRENCY`; if no permit is free
the request gets `429`. At most 64 jobs are accepted.

## Measured example

Local macOS x86_64, gitlab g challenge:

- single solve: **4.8 s**, `cleared=true`;
- two concurrent `/solve`: **6.6 s** and **7.6 s**, both cleared with different cookies;
- two-job `/solve-many`: **8.9 s** and **10.0 s**, both cleared;
- `wreq-js` with the server cookie: **3/3 HTTP 200**, no challenge.

Timings depend on CPU, network and challenge variant. Use `CF_CONCURRENCY` no higher than real CPU
capacity; V8 solves are CPU-heavy.

## Using the cookie with wreq-js

```js
const response = await fetch("http://127.0.0.1:8080/solve", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ url: "https://gitlab.com/users/sign_in", clearance_only: true })
});
const { cookie_header, user_agent } = await response.json();

const page = await fetch("https://gitlab.com/users/sign_in", {
  browser: "chrome_149",
  os: "macos",
  headers: { "User-Agent": user_agent, Cookie: cookie_header }
});
```

## Deployment notes

- Bind to loopback behind your own authenticated reverse proxy. The endpoint fetches arbitrary
  URLs and executes challenge JavaScript; do not expose it as an open proxy.
- Keep one egress IP per solve. Rotating proxies are supported with `proxy`/`secondary_proxy`.
- `429` means the local concurrency cap was reached; retry with backoff.
- A failed solve returns `ok:false` with an error; it does not poison later solves.