# Evidence schema

Every statement Instra makes is an evidence item. The Go type is
`internal/evidence.Evidence`; JSON output uses the names below. Documents carry
`schema_version: 1`.

| Field | Meaning |
|---|---|
| `id` | `ev-` and 16 hex digits of a hash over the content. Identical input gives identical IDs; exact duplicates get a suffix such as `-2` |
| `class` | where the knowledge comes from |
| `category` | what it is about, for example `file.write` |
| `source` | module, artifact, file, line range, snapshot IDs |
| `subject` | `kind` (path, package, unit, socket, url, command, ...) and `value` |
| `before`, `after` | values on both sides of an observed change |
| `certainty` | `explicit`, `inferred` or `unresolved`: how directly the source states it |
| `confidence` | `high`, `medium` or `low`: how sure Instra is of its interpretation |
| `availability` | `available`, `partial`, `denied`, `excluded`, `unsupported` or `error` |
| `excerpt` | redacted source text, at most 512 bytes |
| `explanation`, `relevance`, `limitations` | plain language |
| `related` | IDs of evidence this item builds on |
| `attributes` | details that depend on the category |
| `observed_at` | when a change was observed |

## Classes

| Class | Meaning |
|---|---|
| `DECLARED` | the package states it about itself |
| `PREDICTED` | derived from source text that was not run |
| `OBSERVED` | a difference between two snapshots |
| `CORRELATED` | a relationship between the classes above; never proof of a cause |
| `UNKNOWN` | could not be determined |

## Categories

- **Operations:** `file.write`, `file.remove`, `file.executable`, `dir.create`,
  `perm.change`, `owner.change`, `package.install`, `account.change`,
  `net.download`, `privilege.request`, `service.register`, `schedule.register`,
  `shell.startup`, `repo.change`, `access.rules`, `system.hook`, `env.access`, `dynamic.command`,
  `process.invoke`, `script.source`.
- **Packages:** `package.metadata`, `package.dependency`, `package.script`,
  `package.member`, `package.unsafe_entry`.
- **Changes:** `file.added|removed|content|type|mode|owner|link`,
  `config.*` for the same changes in the configuration component,
  `package.added|removed|version|status`, `service.added|removed|state`,
  `socket.added|removed|owner`.
- **Gaps:** `coverage.changed` (only one snapshot could see it),
  `coverage.limited` (neither could), `component.unavailable`, `filesystem.replaced`,
  `analysis.syntax`, `analysis.unsupported`, `analysis.truncated`.
- **Correlation:** `correlation.` followed by the outcome.

## Coverage of a script

`script.coverage`, and `coverage` of each maintainer script, say how much of the
behaviour was understood. This is separate from `syntax`, which only says whether
the text could be parsed.

| Field | Counts |
|---|---|
| `commands` | simple commands examined, including repeated ones |
| `recognized` | operations with a known target |
| `unresolved` | operations whose target is not known |
| `external` | other programs that would run (`process.invoke`) |
| `unclassified` | known tools used in a way that is not understood (`attributes.unclassified`) |
| `dynamic`, `sourced` | code only known at run time; other scripts |
| `complete`, `reasons` | whether nothing of this is left open, and what is |

`script.limit` names the limit that ended an analysis early. Assessments made
before the release of 1.0.0 have no coverage; it is then shown as not recorded.

## Correlation outcomes

| Outcome | Meaning |
|---|---|
| `consistent` | a difference of the predicted kind was observed |
| `conflicting` | the same property has another value, or the subject is gone |
| `not_observed` | both snapshots could see everything the operation affects, and no such difference exists |
| `unmatched` | an observed difference that nothing predicted |
| `insufficient` | the target is unknown, or snapshots cannot show the effect |
| `incompatible_scope` | at least one snapshot could not see the subject |

## Path text

Paths are bytes, not text. `subject.value` holds a reversible escape: control
characters and invalid UTF-8 appear as `\xNN`, invisible and bidirectional
characters as `\uNNNN` or `\UNNNNNNNN`, and a backslash as `\\`.
If redaction changed a path, `attributes.redacted` is `true` and it cannot be
reversed.
