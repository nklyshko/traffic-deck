# Filter syntax

A mitmproxy-style filter language, used by the TUI's `f` prompt and by the MCP
`filter_flows` tool. The language lives in the **gateway** — viewers send the expression
as typed and render what comes back, so the TUI, MCP and any third-party viewer get
identical results by construction ([ADR-0012](adr/0012-server-side-filtering-and-pagination.md)).

## Grammar

Terms are separated by **spaces** and ANDed. `!` before a term negates it. A bare regex
matches the URL.

```
~d api\.example\.com ~c 4.. !~t json
```

There are **no boolean operators**. `&`, `|`, `and`, `or` and parentheses are not part of
the grammar, and a stray one is matched as a regex against the URL rather than rejected —
so `~d example\.com & ~c 200` quietly filters on something else. Arguments are unquoted
regexes (`~d api\.example\.com`, not `~d 'api\.example\.com'` — the quotes would match
literally), and `~s`/`~q`/`~fav` take no argument, so a status code goes in `~c 200`,
never `~s 200`.

Expressions that parse but probably don't mean what they look like come back with
**advisory hints** — a stray boolean token, parentheses, a bare three-digit number, a
quoted argument — shown as warnings beside the results. The hints are part of the
language, so every client gets them.

## Terms

Taking a regex argument:

| Term | Matches |
|---|---|
| `~m <re>` | request method |
| `~d <re>` | domain (the authority alone — no scheme, no path). An internationalized host matches in either form: `~d судебныерешения` and `~d xn--90afdbaav0bd1afy6eub5d` both find `xn--90afdbaav0bd1afy6eub5d.xn--p1ai`, as do `~u` and a bare regex |
| `~u <re>` | full URL |
| `~c <re>` | response status code |
| `~t <re>` | content type |
| `~conn <re>` | transport connection id (`tcp.stream` index, or `quic:<id>`) |
| `~stream <re>` | HTTP/2/3 stream id within the connection |
| `~h <re>` | headers, either direction |
| `~hq <re>` / `~hs <re>` | request / response headers |
| `~b <re>` | body, either direction |
| `~bq <re>` / `~bs <re>` | request / response body |
| `~tag <re>` | tag name |
| `~group <re>` | group name |
| `~mark <re>` | color mark |
| `~comment <re>` | comment text |
| `~meta <key>=<re>` | source metadata (`~meta <key>` alone matches presence) |

Taking no argument: `~s` has a response · `~q` has no response · `~fav` favorited.

Headers are matched as `name: value` lines, so `~hs set-cookie` finds a `Set-Cookie` and
`~h 'x-api-key: abc'` — without the quotes — pins a value.

**`~h*` and `~b*` are new**, and only possible because filtering moved server-side: the
viewer used to hold only the bodies it had been sent, so the terms were unimplementable
there. Together they cover what MCP's separate content search used to do.

## Cost, and what it means for a big session

Terms are evaluated cheapest-first: **columns, then headers, then bodies**. A row rejected
by `~m` never reads a header, and one rejected by a header never reads a body. So put the
narrowing metadata terms in the same expression as a `~b` — `~d api\.example\.com ~c 5..
~bs BanShadow` reads bodies only for the handful of rows that already passed the rest.

A filter matching very little costs a scan. Each query is bounded by a scan cap (20,000
rows); when it is reached the reported count is a lower bound, which the TUI renders as
`N+ matching`. Navigation never depends on that number — see
[the TUI guide](tui.md#the-flow-table-is-a-window-not-a-page).

## Filtering a message timeline

The WebSocket / parsed-message timeline (the TUI's `M` screen, MCP's `list_messages`)
takes a filter too, in the **same grammar over a different record**. A frame has a payload,
an opcode and a direction — no method, status, URL or headers — so it has its own terms:

| Term | Matches |
|---|---|
| `~b <re>` | payload text |
| `~op <re>` | opcode (`text`, `binary`, `ping`, `pong`, `close`, `continuation`) |
| `~from <re>` | direction, matched against `client` or `server` |
| `~meta <key>=<re>` | a header field the decoder read off the frame (`~meta <key>` alone matches presence) |
| `~mark <re>` / `~tag <re>` / `~group <re>` / `~comment <re>` | annotations, as for flows |
| `~fav` | favorited (no argument) |

`~meta` reaches what a protocol decoder pulled out of the frame's own header — for example,
`bip.cmd`, `bip.seq`, `bip.opcode`. The keys are the decoder's, not the gateway's, so
`~meta bip.cmd=Response` filters a protocol the language has never heard of. The TUI shows
the same fields as columns (see [the TUI guide](tui.md#decoder-fields-are-columns)).

`~op` stays the **transport's** opcode — `binary`/`text`/`ping`/`pong` for a WebSocket, the
decoder's name for a raw TCP stream. A protocol that carries its own opcode puts it in
`~meta`, so `~op ping` means the RFC 6455 control frame and only that, even on a connection
whose payloads carry an application-level ping of their own.

A **bare regex matches the payload**, not a URL — a frame has none. The payload is the one
expensive term, so it is evaluated after opcode, direction and annotations, exactly as
`~b` sorts after the columns on the flow side.

A flow term used here — `~m`, `~c`, `~d`, `~h`, `~u` — is **refused by name**, not matched
against the payload. That is the one deliberate difference from the flow dialect, which
lets an unknown `~term` fall through to a bare regex and cannot stop doing so without
changing what existing expressions mean. Here the terms a reader is most likely to bring
over are precisely the ones that would match nothing and read as an empty timeline.

```
~op text ~b subscribe            the subscribe frames
~from client ~b heartbeat        what the client sends as keepalive
!~op ping !~op pong              the timeline minus the keepalives
~meta bip.cmd=Response           responses, by the decoder's own header field
~meta bip.seq=^17$ ~from client  the request half of one decoded exchange
```

Backfill and live arrivals go through the one predicate, so a filtered timeline stays
filtered as it grows rather than holding only until the next frame.

## Regexes are RE2

The gateway uses Go's RE2, so **lookarounds and backreferences are not supported** and are
refused at compile time with an error naming the construct — never accepted and silently
matching something else. Matching is case-insensitive.

This also matters for safety: MCP listens on a port, so a filter expression is remote
input to the gateway's CPU, and RE2 has no catastrophic backtracking.
