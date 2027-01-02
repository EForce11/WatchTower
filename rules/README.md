# Detection rules

Sigma-compatible YAML rules (see docs/architecture.md section 4.2).

## Layout

    rules/
      wes-mapping.yaml            Sigma field name -> WES field path
      <scope>/<os>/<service>/     e.g. agent/linux/sshd/
        <name>.yml                one rule per file
        <name>.samples.yml        test events for that rule

## Conventions

- One rule per file. Multi-document files are tolerated by the loader but
  discouraged; they share a single samples file.
- Rule `id` is a unique UUID. `level` is one of informational, low, medium,
  high, critical.
- Everything is strict: an unknown key, field, modifier or requirement, and a
  selection that the condition does not use, are errors. So is a rule file with
  the ending `.yaml`.
- `embed.go` builds the rules into the binaries.

These keys of Sigma are accepted and have no effect: `status`, `description`,
`references`, `author`, `date`, `modified`, `tags`, `falsepositives`, `related`,
`license` and `logsource`. **`logsource` is not matched:** say in the detection
which events are meant, for example `class: authentication, auth.service: sshd`.

## Detection

    detection:
      sel: { class: http_activity, http.status: [403, 404] }
      tool: { http.user_agent|contains: [sqlmap, nikto] }
      own: { src.ip|cidr: 10.0.0.0/8 }
      condition: sel and tool and not own

- A map is "and". A list of values is "or", and so is a list of maps. Keywords
  without a field are not supported.
- Every field must be listed in `wes-mapping.yaml`. Enum values are words in
  lower case, such as `authentication` and `failure`.
- Values are strings or numbers and are compared without case. `*` is any text
  and `?` one character; `\*`, `\?` and `\\` are the characters themselves. Put
  numbers in an unusual form, such as `0404` or `.7`, in quotes.
- Modifiers: `contains`, `startswith`, `endswith`, `re` and `cidr`. All but
  `cidr` can have `|all` behind them: then every value of the list must match.
- `re` is RE2, is case-sensitive unless it begins with `(?i)`, and finds its
  text anywhere in the value.
- A missing field does not match, whatever the value. So `not sel` is true if
  `sel` needs a field that the event does not have.
- Conditions: `and`, `or`, `not`, brackets, `1 of sel*`, `all of sel*`,
  `1 of them`, `all of them`. `them` leaves out names that begin with `_`.

**Cost.** A client can send paths and queries of up to 16 KiB. An expression
takes about 0.3 ms for that on a fast machine, and several times that with a
counted repetition such as `.{0,100}`. Use `contains` where it is enough,
avoid counted repetitions, and put `class` into the same selection as `re`, so
that other events do not reach it.

## Correlation

    correlation:
      type: event_count
      rules: [8f0c6c1e-1f6b-4c3e-9a3e-0b5f8e6b2a11]
      group-by: [src.ip]
      timespan: 60s
      condition: { gte: 5 }

| `type` | True if, within the timespan, |
|---|---|
| `event_count` | there are enough events of any of the rules |
| `value_count` | `condition.field` had enough different values |
| `temporal` | each of the rules occurred |
| `temporal_ordered` | the rules occurred in the order of the list, in different events |

- `condition` has `gte` or `gt`, for 1 to 1000 events or values. The temporal
  types have none.
- `timespan` is from `1s` to `24h`, with `s`, `m`, `h` or `d`.
- `group-by` needs at least one field. An event without one of the fields does
  not count. `source_trust` is always part of the group.
- `rules` has the IDs of rules or of other correlations. While the condition of
  a correlation is true, each of its events counts for the one that references
  it.
- **A referenced rule gives no finding of its own**, also if it is a correlation
  itself, unless it has `custom.generate: true`.
- A finding comes once, when the condition becomes true, and again only after
  the group had no event for a whole timespan.

## Extensions

| Key below `custom` | Meaning |
|---|---|
| `scope` | `agent` (default) or `core`. Rules of Core are checked, but not loaded by the agent, and rules of the agent cannot reference them |
| `requires` | list of what the rule needs. `process_exec`: Tier A or B. Elsewhere the rule is inactive, and so is a correlation that references it |
| `generate` | `true`: the rule gives findings although a correlation references it |
| `response` | recommendation to Core: `{ action: BAN_TEMP, ttl: 900s }` (at most 7 days) or `RATE_LIMIT` (at most 15 minutes) |

## Samples file

    match:     # each entry must give a finding of the rule
      - { class: authentication, auth.outcome: failure, src.ip: 203.0.113.7 }
      - { repeat: 5, every: 2s, event: { … } }
    no_match:  # must not: the false-positive regression corpus
      - - { repeat: 4, every: 2s, event: { … } }
        - { after: 30s, event: { … } }

An entry is an event, a sequence, or a list of these that runs in order. Events
have the field names of `wes-mapping.yaml`. `repeat`, `every` and `after` (a
pause before the first event) are optional. Each entry runs on a fresh engine
with all rules. A rule that gives no finding of its own must match instead.

Both keys are required and must be lists; write `[]` for an empty one (a bare
`match:` is null and is rejected).

## Checking

    make test-rules
