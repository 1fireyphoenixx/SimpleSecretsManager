package server

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A client that never finishes its body must not hold the only DB connection.
func TestStalledBodyDoesNotBlockServer(t *testing.T) {
	f := newFixture(t, "sqlite", filepath.Join(t.TempDir(), "server.db"))
	f.login()
	f.unlock()
	writer := f.request("admin/write-credentials", "POST", map[string]any{"name": "w", "paths": []string{"a/*"}, "allow_create": true}, "", 200)["token"].(string)
	cookie := f.client.Jar.Cookies(mustRequest(t, f.http.URL).URL)[0]
	for _, tc := range []struct{ name, path, headers string }{
		{"login", "login", ""},
		{"enroll", "enroll", ""},
		{"anonymous write", "write/a/b", ""},
		{"authenticated write", "write/a/b", "Authorization: Bearer " + writer + "\r\n"},
		{"administrator", "admin/secrets/a/b", "Cookie: ssm_session=" + cookie.Value + "\r\nX-CSRF-Token: " + f.csrf + "\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, e := tls.Dial("tcp", f.http.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true}) // Local test server.
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			fmt.Fprintf(conn, "POST /api/v1/%s HTTP/1.1\r\nHost: test\r\n%sContent-Length: 100\r\n\r\n{", tc.path, tc.headers)
			time.Sleep(200 * time.Millisecond) // Let the handler reach the body.
			client := *f.client
			client.Timeout = 3 * time.Second
			res, e := client.Get(f.http.URL + "/api/v1/admin/status")
			if e != nil {
				t.Fatalf("stalled body blocked another request: %v", e)
			}
			res.Body.Close()
			if res.StatusCode != 200 {
				t.Fatalf("got %d", res.StatusCode)
			}
		})
	}
}

func TestBodyLimits(t *testing.T) {
	f := newFixture(t, "sqlite", filepath.Join(t.TempDir(), "server.db"))
	f.request("login", "POST", map[string]string{"name": "admin", "password": strings.Repeat("x", maxAnonymousBody)}, "", 400)
	f.login()
	f.unlock()
	// Secrets larger than the anonymous limit still work, up to the 2 MiB limit.
	f.request("admin/secrets/large", "POST", map[string]string{"value": strings.Repeat("x", 1<<20)}, "", 200)
	f.request("admin/secrets/huge", "POST", map[string]string{"value": strings.Repeat("x", maxBody)}, "", 400)
	f.request("write/large", "POST", map[string]string{"value": "x"}, "invalid", 401)
}

// A complete JSON value followed by a dropped connection must not be applied.
func TestIncompleteBodyIsEmptied(t *testing.T) {
	f := newFixture(t, "sqlite", filepath.Join(t.TempDir(), "server.db"))
	r := mustRequest(t, "https://test/api/v1/login")
	r.Method = "POST"
	r.Body = io.NopCloser(io.MultiReader(strings.NewReader(`{"name":"admin"}`), brokenReader{}))
	f.app.bufferBody(r)
	if b, e := io.ReadAll(r.Body); e != nil || len(b) != 0 {
		t.Fatalf("incomplete body retained: %q %v", b, e)
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func mustRequest(t *testing.T, url string) *http.Request {
	t.Helper()
	r, e := http.NewRequest("GET", url, nil)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
