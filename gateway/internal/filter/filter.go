// Package filter is the flow filter language, evaluated in the gateway (ADR-0012).
//
// It was previously implemented twice, in the TUI and in the MCP server, over each
// viewer's in-memory copy of a whole session. Evaluating it here means one implementation
// for every client, and — because the predicate now runs in the same process as the
// bundle — makes body matching possible at all.
//
// The grammar is mitmproxy-style and deliberately flat: space-separated terms, ANDed, a
// leading `!` negating one. There is no `&`/`|`/`()` grouping; a stray operator is a URL
// regex, which is what Hints exists to warn about.
package filter

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// Direction selects which body a body term reads.
type Direction int

const (
	Request Direction = iota
	Response
)

// Flow is the view of a flow the language can see. Bodies are behind a func because they
// are the one thing that costs a read: body terms sort last, so Body is only called for a
// row that has already passed every cheaper term (ADR-0012 §2a).
type Flow struct {
	Scheme       string
	Method       string
	Authority    string
	Path         string
	Query        string
	Status       uint32
	ContentTyp   string
	ConnectionID string
	StreamID     string
	Protocol     string // "HTTP/1.1", "HTTP/2", "HTTP/3", "TCP", "UDP", "DNS", or a decoder's ("MAX")

	MarkColor  string
	Favorite   bool
	TagNames   []string
	GroupNames []string
	Comments   []string
	Metadata   map[string]string

	// Body returns the decoded body for a direction, or "" if there is none. Nil means
	// bodies are unavailable, in which case body terms simply do not match.
	Body func(Direction) string
	// Headers returns a direction's headers as "name: value" lines. Like Body it is a
	// func, because headers live in a side table: loading them for every row of a session
	// would recreate the memory problem this design exists to avoid, so they are read only
	// for a row that reached a header term.
	Headers func(Direction) string
}

// URL is the haystack for `~u` and for a bare regex, composed the way the viewers
// compose it for display so a filter matches what the user sees.
func (f *Flow) URL() string { return f.url(f.Authority) }

func (f *Flow) url(authority string) string {
	scheme := f.Scheme
	if scheme == "" {
		scheme = "https"
	}
	u := scheme + "://" + authority + f.Path
	if f.Query != "" {
		u += "?" + f.Query
	}
	return u
}

func (f *Flow) body(d Direction) string {
	if f.Body == nil {
		return ""
	}
	return f.Body(d)
}

func (f *Flow) headers(d Direction) string {
	if f.Headers == nil {
		return ""
	}
	return f.Headers(d)
}

// Predicate is a compiled filter.
type Predicate struct{ terms []term }

type term struct {
	neg bool
	// cost orders evaluation: columns (0) are free, headers (1) read a side table, bodies
	// (2) read a blob. Sorting by it means each tier only pays for what survived the one
	// before, which is what keeps a body term affordable at all.
	cost int
	eval func(*Flow) bool
}

const (
	costColumn = iota
	costHeader
	costBody
)

// Match reports whether f satisfies every term. A nil Predicate matches everything, so
// an empty filter needs no special case at the call site.
func (p *Predicate) Match(f *Flow) bool {
	if p == nil {
		return true
	}
	for _, t := range p.terms {
		ok := t.eval(f)
		if t.neg {
			ok = !ok
		}
		if !ok {
			return false
		}
	}
	return true
}

// ReadsBodies reports whether any term needs a body, so a caller can skip wiring the
// loader for the common filter that does not.
func (p *Predicate) ReadsBodies() bool { return p.readsAtLeast(costBody) }

// ReadsHeaders reports the same for headers.
func (p *Predicate) ReadsHeaders() bool { return p.readsAtLeast(costHeader) }

func (p *Predicate) readsAtLeast(cost int) bool {
	if p == nil {
		return false
	}
	for _, t := range p.terms {
		if t.cost == cost {
			return true
		}
	}
	return false
}

// grammar is one dialect's term table: which terms take a regex argument, which take
// none, and whether an unrecognised `~term` is an error. The flow language and the
// message language (message.go) share the tokenizer and differ only here.
type grammar struct {
	args  map[string]bool
	flags map[string]bool
	// strictTerms rejects a `~`-prefixed token the dialect does not define, instead of
	// letting it fall through to a bare regex. Only the message language sets it; the
	// header of message.go says why.
	strictTerms bool
	// what names the dialect in an error, e.g. "unknown message filter term".
	what string
	// hint listing the valid terms, appended to an unknown-term error.
	terms string
	// bareWhat is what a bare regex matches in this dialect, for the hint that explains
	// where a stray `&` ended up.
	bareWhat string
}

// flowGrammar is the flow filter dialect.
var flowGrammar = grammar{
	args: map[string]bool{
		"~m": true, "~d": true, "~u": true, "~c": true, "~t": true,
		"~conn": true, "~stream": true, "~proto": true,
		"~mark": true, "~tag": true, "~group": true, "~comment": true, "~meta": true,
		"~h": true, "~hq": true, "~hs": true,
		"~b": true, "~bq": true, "~bs": true,
	},
	flags:    map[string]bool{"~s": true, "~q": true, "~fav": true},
	what:     "flow filter",
	bareWhat: "the URL",
}

type parsed struct {
	term string // "" for a bare URL regex
	arg  string
	neg  bool
}

// parse tokenizes into (term, arg, negated) triples. Shared by Compile and Hints so the
// hints always describe the same parse the predicate was built from.
func parse(expr string, g grammar) ([]parsed, error) {
	toks := strings.Fields(expr)
	var out []parsed
	for i := 0; i < len(toks); i++ {
		t, neg := toks[i], false
		if t == "!" {
			neg = true
			i++
			if i >= len(toks) {
				break
			}
			t = toks[i]
		} else if strings.HasPrefix(t, "!") && len(t) > 1 {
			neg, t = true, t[1:]
		}

		switch {
		case g.flags[t]:
			out = append(out, parsed{term: t, neg: neg})
		case g.args[t]:
			i++
			if i >= len(toks) {
				if t == "~meta" {
					return nil, fmt.Errorf("~meta needs a key=regex (or key) argument")
				}
				return nil, fmt.Errorf("%s needs an argument", t)
			}
			out = append(out, parsed{term: t, arg: toks[i], neg: neg})
		case g.strictTerms && strings.HasPrefix(t, "~"):
			return nil, fmt.Errorf("unknown %s term %q — %s", g.what, t, g.terms)
		default:
			out = append(out, parsed{arg: t, neg: neg})
		}
	}
	return out, nil
}

// compileRx compiles a term's regex. Matching is case-insensitive, as it has always been
// in the viewers — dropping that would change the meaning of every filter already in use.
//
// The engine here is RE2, which has no lookarounds or backreferences. Those are refused
// with an error naming the construct rather than silently matching a different set: a
// filter that quietly stops meaning what it meant is the failure worth avoiding
// (ADR-0012 §3).
func compileRx(pat string) (*regexp.Regexp, error) {
	rx, err := regexp.Compile("(?i)" + pat)
	if err == nil {
		return rx, nil
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "(?="), strings.Contains(msg, "(?!"):
		return nil, fmt.Errorf("bad regex %q: lookahead is not supported", pat)
	case strings.Contains(msg, "(?<"):
		return nil, fmt.Errorf("bad regex %q: lookbehind is not supported", pat)
	case strings.Contains(msg, "invalid escape sequence"):
		return nil, fmt.Errorf("bad regex %q: backreferences are not supported (%v)", pat, err)
	}
	return nil, fmt.Errorf("bad regex %q: %v", pat, err)
}

// Compile turns an expression into a Predicate, or nil for an empty one. tagNames and
// groupNames map ids to names, since `~tag`/`~group` match what the user sees.
func Compile(expr string, tagNames, groupNames map[string]string) (*Predicate, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, nil
	}
	terms, err := parse(expr, flowGrammar)
	if err != nil {
		return nil, err
	}

	p := &Predicate{}
	for _, t := range terms {
		trm := term{neg: t.neg}
		switch t.term {
		case "~s":
			trm.eval = func(f *Flow) bool { return f.Status != 0 }
		case "~q":
			trm.eval = func(f *Flow) bool { return f.Status == 0 }
		case "~fav":
			trm.eval = func(f *Flow) bool { return f.Favorite }
		case "~meta":
			key, pat, hasPat := strings.Cut(t.arg, "=")
			if !hasPat || pat == "" {
				// `~meta key` with no `=` matches flows carrying the key at all.
				trm.eval = func(f *Flow) bool { _, ok := f.Metadata[key]; return ok }
				break
			}
			rx, err := compileRx(pat)
			if err != nil {
				return nil, err
			}
			trm.eval = func(f *Flow) bool { return rx.MatchString(f.Metadata[key]) }
		case "~h", "~hq", "~hs":
			rx, err := compileRx(t.arg)
			if err != nil {
				return nil, err
			}
			trm.cost = costHeader
			switch t.term {
			case "~hq":
				trm.eval = func(f *Flow) bool { return rx.MatchString(f.headers(Request)) }
			case "~hs":
				trm.eval = func(f *Flow) bool { return rx.MatchString(f.headers(Response)) }
			default:
				trm.eval = func(f *Flow) bool {
					return rx.MatchString(f.headers(Request)) || rx.MatchString(f.headers(Response))
				}
			}
		case "~b", "~bq", "~bs":
			rx, err := compileRx(t.arg)
			if err != nil {
				return nil, err
			}
			trm.cost = costBody
			switch t.term {
			case "~bq":
				trm.eval = func(f *Flow) bool { return rx.MatchString(f.body(Request)) }
			case "~bs":
				trm.eval = func(f *Flow) bool { return rx.MatchString(f.body(Response)) }
			default:
				trm.eval = func(f *Flow) bool {
					return rx.MatchString(f.body(Request)) || rx.MatchString(f.body(Response))
				}
			}
		default:
			rx, err := compileRx(t.arg)
			if err != nil {
				return nil, err
			}
			get := fieldGetter(t.term, tagNames, groupNames)
			if t.term != "~d" && t.term != "~u" && t.term != "" {
				trm.eval = func(f *Flow) bool { return rx.MatchString(get(f)) }
				break
			}
			// An internationalized host is on the wire, and so in Authority, as punycode
			// (xn--…), but a reader types it as it reads: both forms match, tried apart so
			// an anchor or a `!` means the same against either.
			trm.eval = func(f *Flow) bool {
				if rx.MatchString(get(f)) {
					return true
				}
				u, ok := f.unicodeAuthority()
				if !ok {
					return false
				}
				if t.term == "~d" {
					return rx.MatchString(u)
				}
				return rx.MatchString(f.url(u))
			}
		}
		p.terms = append(p.terms, trm)
	}

	// Cheapest first, so a row is rejected by a column before it costs a header read, and
	// by a header before it costs a blob.
	sort.SliceStable(p.terms, func(i, j int) bool { return p.terms[i].cost < p.terms[j].cost })
	return p, nil
}

// fieldGetter returns the haystack for a term; "" (a bare regex) matches the URL.
func fieldGetter(name string, tagNames, groupNames map[string]string) func(*Flow) string {
	switch name {
	case "~m":
		return func(f *Flow) string { return f.Method }
	case "~d":
		return func(f *Flow) string { return f.Authority }
	case "~c":
		return func(f *Flow) string {
			if f.Status == 0 {
				return ""
			}
			return strconv.FormatUint(uint64(f.Status), 10)
		}
	case "~t":
		return func(f *Flow) string { return f.ContentTyp }
	case "~conn":
		return func(f *Flow) string { return f.ConnectionID }
	case "~stream":
		return func(f *Flow) string { return f.StreamID }
	case "~proto":
		return func(f *Flow) string { return f.Protocol }
	case "~mark":
		return func(f *Flow) string { return f.MarkColor }
	case "~tag":
		return func(f *Flow) string { return strings.Join(resolve(f.TagNames, tagNames), " ") }
	case "~group":
		return func(f *Flow) string { return strings.Join(resolve(f.GroupNames, groupNames), " ") }
	case "~comment":
		return func(f *Flow) string { return strings.Join(f.Comments, " ") }
	default: // "~u" and a bare regex
		return func(f *Flow) string { return f.URL() }
	}
}

// unicodeAuthority is Authority with a punycode host in the Unicode form a browser shows,
// and false when there is nothing to convert.
func (f *Flow) unicodeAuthority() (string, bool) {
	if !strings.Contains(strings.ToLower(f.Authority), "xn--") {
		return "", false
	}
	host, port, err := net.SplitHostPort(f.Authority)
	if err != nil {
		host, port = f.Authority, ""
	}
	u, err := idna.Display.ToUnicode(host)
	if err != nil || u == host {
		return "", false
	}
	if port != "" {
		u = net.JoinHostPort(u, port)
	}
	return u, true
}

// resolve maps ids to names, leaving an id in place when it has no name — the viewers do
// the same, so a filter still matches something for an annotation the client hasn't seen.
func resolve(ids []string, names map[string]string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if n, ok := names[id]; ok {
			out = append(out, n)
		} else {
			out = append(out, id)
		}
	}
	return out
}

// Hidden reports whether a flow is left out of a view unless the caller asks for it: a
// DNS lookup, a proxy tunnel (a CONNECT, which a browser source records before the
// requests it carries), or a connection a capture source recorded because nothing
// decoded it — rejected TLS (a pinned app), closed before any request, UDP with no
// decoder. They are kept so a reader can learn the capture saw them, but they are not
// traffic to read. A raw TCP stream nothing claimed (tcp_passthrough) is not hidden: its
// payload is there.
func Hidden(f *Flow) bool {
	return HiddenReason(f.Protocol, f.Method, f.Metadata[ConnOutcomeKey]) != ""
}

// HiddenReason names why a flow is hidden by default, or "" when it is not: "dns",
// "proxy_tunnel", or the conn.outcome of a connection nothing decoded. It is sent on every
// flow (Flow.hidden_reason), so a viewer labels a hidden row without repeating this rule.
func HiddenReason(protocol, method, outcome string) string {
	switch {
	case protocol == HiddenProtocol:
		return "dns"
	case method == HiddenMethod:
		return "proxy_tunnel"
	case slices.Contains(HiddenOutcomes, outcome):
		return outcome
	}
	return ""
}

// HiddenProtocol, HiddenMethod and HiddenOutcomes are what Hidden tests, exported for the
// store's exact count of a session's hidden flows — which has to say the same thing in SQL.
const (
	HiddenProtocol = "DNS"
	HiddenMethod   = "CONNECT"
)

var HiddenOutcomes = []string{
	"tls_rejected", "upstream_tls_failed", "no_request", "udp_undecoded",
	"no_key", "handshake_incomplete", "unsupported", "unparsed",
}

// ConnOutcomeKey is the flow metadata key a capture source sets on a connection nothing
// decoded, naming why (capture/capture_mitmproxy).
const ConnOutcomeKey = "conn.outcome"
