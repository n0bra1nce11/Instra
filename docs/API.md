# API

`instra ui` serves this API to its own workspace on a loopback address. It is
versioned (`/api/v1`), but V1 makes no compatibility promise to other clients.

## Rules for every request

- `Host` must be exactly the address that `instra ui` printed. Otherwise: 421.
- Requests from other sites are refused with 403. Requests other than `GET` need
  an `Origin` header with the same address. There is no CORS.
- Every route except `POST session` needs the session cookie **and** the header
  `X-Instra-Key`. The key comes from `POST session` and is never in a cookie,
  because browsers share cookies between all ports of `127.0.0.1`.
- JSON bodies are at most 1 MiB. Unknown fields are refused.
- An unread or stalled body ends the connection after 5 seconds (JSON 15, uploads
  30 without progress, 15 minutes in total).

Errors have one form:

```json
{"error": {"code": "not_found", "message": "…", "details": null}}
```

| Status | Codes |
|---|---|
| 400 | `invalid_request`, `confirmation_required` |
| 401 | `unauthenticated`, `invalid_token` |
| 403, 421 | `cross_site`, `wrong_host` |
| 404, 405 | `not_found`, `method_not_allowed` |
| 408 | `timeout` |
| 409 | `exists`, `referenced`, `incompatible_snapshots`, `cancelled` |
| 411, 413, 415 | `invalid_request`, `too_large` |
| 422 | `cannot_inspect` |
| 429 | `busy`, `too_many_attempts` |
| 500, 503, 507 | `internal`, `stopping`, `storage_full` |

## Session

| Route | Body and answer |
|---|---|
| `POST session` | `{token}` → `{key}` and a cookie. A token works once, for five minutes |
| `GET session` | `{signed_in, idle_minutes, version}` |
| `DELETE session` | 204. Signs out every tab |

## Work in the background

Inspections, snapshots and comparisons answer 202 with a job. At most two
inspections, one snapshot and one comparison run at once.

| Route | Purpose |
|---|---|
| `POST inspections?name=FILE` | raw file as `application/octet-stream`, with `Content-Length` |
| `POST snapshots` | `{name, components, roots, exclude, for, approve, hash_targets}`. A field left out means the configured default |
| `POST comparisons` | `{before, after, against, allow_incompatible}` |
| `GET jobs`, `GET jobs/{id}` | `{id, kind, label, state, stage, done, started_at, finished_at, result, error}`; `state` is `running`, `succeeded`, `failed` or `cancelled` |
| `DELETE jobs/{id}` | asks the job to stop: 204 |

Each of the three `POST` routes accepts `?job=ID` (16 to 64 letters, digits or
dashes). The caller then knows the ID before the answer arrives.

## Data

Lists take `limit` (at most 500) and return `next`. Send it back as `cursor`
(`after` for snapshot items). `0`, or an empty text for items, means the end.

| Route | Parameters and answer |
|---|---|
| `GET overview` | `{database, totals, recent, snapshots}` |
| `GET assessments` | `kind` (`script`, `package`, `comparison`, or `artifact` for the first two), `q` → `{assessments, next}` |
| `GET assessments/{id}` | `{assessment, evidence_counts, file_count}` without evidence and files |
| `GET assessments/{id}/evidence` | `class`, `category`, `q`, `ids` → `{evidence, next, total}`. `q` searches subject, category, source and explanation |
| `GET assessments/{id}/files` | `q` → `{files, next, total}` |
| `DELETE assessments/{id}` | `{confirm: ID}` → `{deleted}` |
| `POST assessments/prune` | `{keep_last, older_than_days, dry_run}` lists. With `{confirm: true, ids}` it deletes, but only listed IDs that the policy still covers |
| `GET findings` | `level`, `category`, `q` → `{findings, next}` |
| `GET snapshots`, `GET snapshots/{id}` | `{snapshots, next}`; `{snapshot, targets, target_counts, incomplete_reasons}` |
| `GET snapshots/{id}/items` | `component`, `q`, `after` → `{items, next, total}` |
| `POST snapshots/scope` | the body of `POST snapshots` → `{scope, targets, target_counts}`; records nothing |
| `DELETE snapshots/{id}` | `{confirm: ID, with_assessments: [IDs]}`. 409 `referenced` lists the comparisons that must be named |
| `GET rules`, `POST rules/validate` | `{rules}`; `{yaml}` → `{valid, count, problems}` |
| `GET reports/{id}` | `format` (`json`, `html`, `markdown`), `include_host=true` → a download |
| `GET settings`, `GET doctor` | read only |

Evidence fields are described in [EVIDENCE_SCHEMA.md](EVIDENCE_SCHEMA.md).
