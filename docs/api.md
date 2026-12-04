# HTTP API

The frontend talks to the backend over a small JSON API. It has no user authentication; every response uses
`Cache-Control: no-store` so browser caching cannot hide server updates. When the operator sets `API_DOCS=true`, the
OpenAPI schema is served at `/openapi.json`. There is no interactive Swagger UI or ReDoc page, because those would load
third-party assets.

| Endpoint                                  | Purpose                                                   |
| ----------------------------------------- | --------------------------------------------------------- |
| `GET /api/health`                         | Health check for containers and uptime monitors           |
| `GET /api/config`                         | Server features for the frontend (see below)              |
| `GET /api/cves/{id}?families=…&refresh=…` | One case: CVE record and normalized vendor evidence       |
| `GET /api/cves/{id}/stream?families=…`    | Same, streamed as newline-delimited JSON while areas load |
| `PUT /api/workspaces/{uuid}/watches`      | Replace the watch set of one anonymous workspace          |
| `GET /api/tmds`                           | Trend Micro agent and Kernel Support Package inventory    |
| `GET /api/discovery`                      | Suggested CVEs: one shared list of recent candidates      |

## `GET /api/health`

- `200` with `"status": "ok"`: everything works.
- `200` with `"status": "degraded"`: the server works, but one or more upstream vendor sources are currently failing.
  This is not a reason to restart the container.
- `503` with `"status": "stalled"`: a background worker has not completed a loop iteration within its expected time
  and is stuck or dead. Container health checks that use a plain `GET` (as the image's `HEALTHCHECK` does) then mark
  the container unhealthy so it is restarted.

External uptime monitors should check for HTTP `200`.

The body also carries `version` (from `pyproject.toml`) and `commit`, the full Git commit SHA the server was built from
(`null` when unknown). `GET /api/config` returns both too, and the footer shows them as `v1.1.0 · abc1234`.

## `GET /api/config`

```json
{
  "version": "1.1.0",
  "commit": "3077a07c0ffee3077a07c0ffee3077a07c0ffee0",
  "manualRefresh": false,
  "tmds": true,
  "discovery": true,
  "legal": { "imprint": true, "privacy": true },
  "sourceUrl": "https://github.com/jaagut/isitfixed",
  "retentionDays": 10
}
```

## `GET /api/cves/{id}`

`families` is a comma-separated subset of `rhel`, `sles`, `debian`, `ubuntu`, `alpine`, `arch`, `alma`, `rocky` and `oracle`; an empty selection still
returns the CVE record. The response contains the CVE record, normalized `vendorData.evidence`, per-source URLs, fetch
timestamps and errors, and cache metadata (`watched`, `expiresAt`, `lastAttempt`, `retentionDays`, `refreshAfter`,
`nextRefresh`). This endpoint alone does not register a watch.

`nextRefresh` is when the background worker's next scheduled refresh of a watched case is due (`null` when the case is
not watched); the worker picks it up within a few minutes. The browser re-checks the case from the cache shortly
after.

- `refresh=true` forces an upstream refresh. It is rejected with `403` unless the server sets `MANUAL_REFRESH=true`.
- The response arrives within 180 seconds, including any wait for a refresh already in progress. On that deadline the
  server answers with what it has and marks the remaining sources with an error. Reverse proxies need a
  response-header timeout of at least 200 seconds for `/api/cves/*`; the `/stream` variant must not be buffered.
- `404`: the CVE Program has no such ID. `502`: the record and all vendor sources failed.
- `429`: rate limit or capacity reached; the response carries `Retry-After` (seconds).

## `PUT /api/workspaces/{uuid}/watches`

```json
{ "cases": [{ "id": "CVE-2026-98432", "families": ["rhel", "sles"] }] }
```

The request replaces that workspace's complete watch set; send `{"cases": []}` to stop all its watches. Each request
also marks the workspace as active. Limits:

- A workspace may watch up to `MAX_WATCHES_PER_WORKSPACE` CVEs (default 200); above that the server answers `422`.
- Server-wide caps answer `429`: at most `MAX_WATCHED_CVES` distinct watched CVEs (default 1000), `MAX_WORKSPACES`
  workspaces (default 5000) and `MAX_WATCH_ROWS` watch registrations in total (default 50000).
- Caps are checked against the watch set as it would be after the replacement, so a request that reduces a workspace's
  watches is always accepted.

The frontend keeps at most 200 open (non-archived) cases per browser; archived cases are not watched. The workspace
UUID is a bearer secret: anyone who knows it can replace that watch set, so keep it private.

## `GET /api/tmds`

Returns `{"enabled": false}` when the server sets `TMDS_ENABLED=false`. Otherwise it returns the bundled agent
inventory (`products`) and the Kernel Support Package inventory (`ksp`), each with `error`, `attempted`, `checked` and
`source`. See [tmds.md](tmds.md) for the meaning of the fields.

## `GET /api/discovery`

The same list for every caller; it takes no parameters. `{"enabled": false}` when the operator sets
`DISCOVERY_ENABLED=false`. See [evidence.md](evidence.md#suggested-cves) for what qualifies.

```json
{
  "enabled": true,
  "candidates": [
    {
      "id": "CVE-2026-129243",
      "title": "OSGeo GeoServer Incorrect Authorization Vulnerability",
      "added": "2026-11-27",
      "ransomware": false,
      "epss": { "score": 0.71195, "percentile": 0.99419 }
    }
  ],
  "epssDate": "2026-12-04",
  "windowDays": 14,
  "error": null,
  "attempted": 1796396400000,
  "checked": 1796396408000
}
```

Candidates are recent KEV additions, newest first; `title` is KEV's name and `added` its calendar date. `epss` is `null` when FIRST has no score yet.
