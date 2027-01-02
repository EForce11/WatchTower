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
  the ending `.yaml`, or without a rule.
- `embed.go` builds the rules into the binaries.

These keys of Sigma are accepted and have no effect: `status`, `description`,
`references`, `author`, `date`, `modified`, `tags`, `falsepositives`, `fields`,
`related`, `license` and `logsource`. **`logsource` is not matched:** say in the detection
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
- What no event can have is an error: a word that is not in the enum of `class`
  or `auth.outcome`, another `source_trust` than `forgeable` and `container`, an
  `http.status` that is not from 100 to 999, and a pattern for these fields that
  matches none of them. Addresses and networks must have their usual short form,
  such as `2001:db8::1`. Patterns for addresses are not checked, so use `cidr`.
- Modifiers: `contains`, `startswith`, `endswith`, `re` and `cidr`. All but
  `cidr` can have `|all` behind them: then every value of the list must match.
- `re` is RE2, is case-sensitive unless it begins with `(?i)`, and finds its
  text anywhere in the value.
- A missing field does not match, whatever the value. So `not sel` is true if
  `sel` needs a field that the event does not have.
- Conditions: `and`, `or`, `not`, brackets, `1 of sel*`, `all of sel*`,
  `1 of them`, `all of them`. `them` leaves out names that begin with `_`.

- `http.path` and `http.query` are decoded once, and in the query a plus is a
  space. A line break in the query stays (`\n` in an expression). Other control
  characters, a zero byte and invalid UTF-8 are U+FFFD (`\x{FFFD}`). What
  separates parameters and what they hold cannot be told apart any more.
- In `contains` and the like a `*` of SQL or a comment must be written `\*`.

**Cost.** A client can send paths and queries of up to 16 KiB. If the text is
made for it, an ordinary expression takes 1 to 6 ms on a fast machine, a long
list of alternatives the most, and `contains` almost nothing. So use `contains`
where it is enough, and put `class` into the same selection as `re`, so that
other events do not reach it.

An expression that compiles to more than 100 instructions is an error. Ordinary
ones have 15 to 80, but each counted repetition multiplies: `.{0,100}` alone has
200. The same limit holds for values with `?`. It is no promise of speed:
`[\pL ;]{90}` is accepted and takes 30 ms. Avoid repetitions of wide classes,
and measure a new expression with `BenchmarkExpression`. The pack may have 4
expressions (a test checks it), and
`go test ./internal/rules -run '^$' -bench Pack` shows what it costs.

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
  types have none. The field of `value_count` must not be in `group-by`.
- `timespan` is from `1s` to `24h`, with `s`, `m`, `h` or `d`.
- `group-by` needs at least one field. An event without one of the fields does
  not count. `source_trust` is always part of the group and must not be in the
  list, and for the trust `container` so is `container.id`, or `container.name` without an ID.
- The own times of the events decide what is within the timespan, and the order
  for `temporal_ordered`. All that counts together lies in one timespan, also if
  the events arrive out of order. For equal times the arrival decides the order.
- `rules` has the IDs of rules or of other correlations. While the condition of
  a correlation is true, each of its events counts for the one that references
  it.
- **A referenced rule gives no finding of its own**, unless it has
  `custom.generate: true`. A correlation that is referenced must say `true` or
  `false`.
- A finding comes when the condition becomes true. The next one comes after the
  group had no event for a whole timespan, or when the condition is still true
  an hour later.

## Extensions

| Key below `custom` | Meaning |
|---|---|
| `scope` | `agent` (default) or `core`. Rules of Core are checked, but not loaded by the agent, and rules of the agent cannot reference them |
| `requires` | list of what the rule needs. `process_exec`: Tier A or B. Elsewhere the rule is inactive, and so is a correlation that references it. A rule without findings of its own is inactive too if no correlation that references it works on the machine, for example because all have the scope `core` |
| `generate` | only for a rule that a correlation references. `true`: it gives findings of its own; `false`: it does not, which is the default for a detection |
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
Every rule, also one of Core and each rule of a file with several, needs at least
one entry of `match` that it finds.

Both keys are required and must be lists; write `[]` if there is no `no_match` (a
bare `no_match:` is null and is rejected).

## Checking

    make test-rules

This runs the samples of each rule, and `internal/rules/pack_test.go`, which
sends lines of logs through the parsers, the proxy and all rules together: the
attacks must give exactly their finding, and the lines of an ordinary day none.
Add a line there for each false alarm that somebody reports.

## The rules

| Rule | Finds | Level |
|---|---|---|
| SSH brute force | 5 failures in 60 s from an address; recommends a ban of 15 min | medium |
| SSH slow brute force | 20 failures in 1 h from an address | medium |
| SSH user enumeration | 5 different users in 5 min from an address | medium |
| SSH login after failures | 5 failures in 10 min, then a login without a key within 10 min | high |
| Repeated wrong passwords for sudo | sudo gave up twice in 10 min for a user | medium |
| Repeated failed runs of sudo | 3 runs with a wrong password in 10 min for a user, if their number is not known | medium |
| Web path scan | 20 different paths with 404 in 60 s from an address | medium |
| Request for a known hole | what only scanners ask for, such as `/.env` or `${jndi:`; a list of examples; once per address and hour | low |
| Path traversal | `..` as a part of a path, `/etc/passwd` and the like | medium |
| Path traversal with a successful answer | the same with the status 200 or 206 | high |
| SQL injection | `union select`, a comparison that is always true, a delay | medium |
| Command injection | a known command behind a separator of the shell | medium |

The others only count for these and give no finding. What the rules do not see
is in docs/architecture.md, section 9.

**No web rule has a `response` in v0.6.** A web page can make its visitor send any
request to this server, for example with pictures. So an attacker could get the
visitor banned. Applications and crawlers can also reach the 20 missing paths of
"Web path scan" on their own. A failed SSH login needs a program that logs in, so
"SSH brute force" does recommend a ban.
