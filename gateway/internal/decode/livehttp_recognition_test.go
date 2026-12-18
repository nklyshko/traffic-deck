package decode

import "testing"

func TestRecognizeHTTP1(t *testing.T) {
	for _, tc := range []struct {
		name, client, server string
		want                 nativeRecognition
	}{
		{"request", "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n", "", nativeRecognized},
		{"HTTP10", "POST / HTTP/1.0\r\n\r\n", "", nativeRecognized},
		{"extension method", "PROPFIND / HTTP/1.1\r\n\r\n", "", nativeRecognized},
		{"malformed target", "GET /bad path HTTP/1.1\r\n\r\n", "", nativeRecognized},
		{"malformed headers", "GET / HTTP/1.1\r\ninvalid\r\n\r\n", "", nativeRecognized},
		{"server first", "", "HTTP/1.1 200 OK\r\n\r\n", nativeRecognized},
		{"incomplete method", "GE", "", nativeNeedMore},
		{"incomplete request", "GET /", "", nativeNeedMore},
		{"incomplete response", "", "HTTP/1.", nativeNeedMore},
		{"ambiguous method token", "MAGIC!payload", "", nativeNeedMore},
		{"custom binary marker", "MAGIC\x00payload", "", nativeNotRecognized},
		{"custom greeting", "", "greeting", nativeNotRecognized},
		{"binary", "\x0a\x00\x00\x01", "", nativeNotRecognized},
		{"not HTTP", "other-protocol\n", "", nativeNotRecognized},
		{"HTTP2 preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "", nativeNotRecognized},
		{"empty", "", "", nativeNotRecognized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := []byte(tc.client), []byte(tc.server)
			var scan requestLineScan
			for i := 1; i <= len(client); i++ {
				want := new(requestLineScan).request(client[:i])
				if got := scan.request(client[:i]); got != want {
					t.Fatalf("at byte %d: fragmented = %v, whole prefix = %v", i, got, want)
				}
			}
			if got := scan.recognizeHTTP1(client, server); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
	for _, line := range []string{"GET / HTTP/1.1\r\n", "HTTP/1.1 200 OK\r\n"} {
		var scan requestLineScan
		for i := 1; i < len(line); i++ {
			var result nativeRecognition
			if line[0] == 'G' {
				result = scan.recognizeHTTP1([]byte(line[:i]), nil)
			} else {
				result = scan.recognizeHTTP1(nil, []byte(line[:i]))
			}
			if result == nativeNotRecognized {
				t.Fatalf("native prefix rejected at %d: %q", i, line[:i])
			}
		}
	}
}
