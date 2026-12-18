// Package tlsdecrypt passively decrypts TLS application data from a captured record
// stream using an NSS key-log (SSLKEYLOGFILE), so the gateway can decode custom raw-TCP
// protocols live, in-process, without re-running tshark.
//
// Scope:
//   - TLS 1.3 — AEAD suites (AES-128-GCM, AES-256-GCM, CHACHA20-POLY1305); keys from the
//     *_TRAFFIC_SECRET_0 key-log secrets.
//   - TLS 1.2 — the same AEAD suites plus the AES-CBC suites (MAC-then-encrypt); keys from
//     the CLIENT_RANDOM master secret via the TLS 1.2 PRF.
//   - TLS 1.1 / 1.0 — the AES-CBC suites; keys via the TLS 1.0/1.1 PRF (MD5⊕SHA-1). TLS
//     1.1 carries an explicit per-record IV; TLS 1.0 chains an implicit IV between records.
//   - SSL 3.0 — the AES-CBC suites; its own MD5/SHA-1 key block and two-pass record MAC,
//     with an implicit chained IV (see ssl3.go). Long dead; for archived captures only.
//
// Streams using an unsupported version or suite (3DES/RC4) are reported unsupported, and
// the live decoder skips them (ADR-0009). For TLS 1.3 we never need to decrypt the handshake
// (handshake-phase records simply fail the AEAD and are skipped); for SSL 3.0 / TLS 1.0–1.2
// the ChangeCipherSpec marks where each direction's records become encrypted.
package tlsdecrypt

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"sync"
)

// Keylog is an NSS key-log: secrets keyed by (label, client_random). Backed by a file
// that grows during a live capture, so lookups lazily re-read it when a secret is
// missing.
type Keylog struct {
	path string

	mu      sync.Mutex
	secrets map[string][]byte // key: label + ":" + clientRandomHex
	size    int64             // bytes already parsed (incremental re-read)
}

// NewKeylog returns a Keylog backed by path (which may not exist yet / be empty).
func NewKeylog(path string) *Keylog {
	return &Keylog{path: path, secrets: map[string][]byte{}}
}

// Get returns the secret for (label, clientRandom), re-reading the file once if the
// secret isn't known yet (it may have just been appended).
func (k *Keylog) Get(label string, clientRandom []byte) ([]byte, bool) {
	key := label + ":" + hex.EncodeToString(clientRandom)
	k.mu.Lock()
	defer k.mu.Unlock()
	if s, ok := k.secrets[key]; ok {
		return s, true
	}
	k.reloadLocked()
	s, ok := k.secrets[key]
	return s, ok
}

// AddBytes parses NSS key-log lines from an in-memory buffer (such as a pcapng Decryption
// Secrets Block) and adds them to the key-log. Unlike the growing file path, data is
// treated as complete so a trailing newline is not required. Returns the number of secret
// entries parsed.
func (k *Keylog) AddBytes(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.parseLinesLocked(data)
}

// reloadLocked parses any bytes appended to the key-log since the last read.
func (k *Keylog) reloadLocked() {
	if k.path == "" {
		return
	}
	f, err := os.Open(k.path)
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() <= k.size {
		return
	}
	if _, err := f.Seek(k.size, 0); err != nil {
		return
	}
	buf := make([]byte, fi.Size()-k.size)
	n, _ := f.Read(buf)
	// The key-log grows by append and our read can land mid-line (the writer may not have
	// flushed the terminating newline yet). Consume only through the last complete line and
	// leave the trailing partial unconsumed, so its full form is re-read next time —
	// advancing past a half-written secret would parse it truncated and cache a wrong
	// (undecryptable) key permanently, surfacing as a spurious "no key-log secret".
	chunk := buf[:n]
	nl := bytes.LastIndexByte(chunk, '\n')
	if nl < 0 {
		return // no complete line yet
	}
	chunk = chunk[:nl+1]
	k.size += int64(len(chunk))
	k.parseLinesLocked(chunk)
}

func (k *Keylog) parseLinesLocked(chunk []byte) int {
	added := 0
	for _, line := range strings.Split(string(chunk), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		label, crand, secretHex := fields[0], fields[1], fields[2]
		secret, err := hex.DecodeString(secretHex)
		if err != nil {
			continue
		}
		k.secrets[label+":"+strings.ToLower(crand)] = secret
		added++
	}
	return added
}
