package server

import (
	"bytes"
	"io"
	"net/http"
	"strings"

	"simplesecretsmanager/internal/storage"
)

const (
	maxBody          = 2 << 20
	maxAnonymousBody = 64 << 10
)

// bufferBody replaces the network body with an in-memory copy BEFORE the request
// transaction opens. The store has a single connection, so reading from a slow
// or stalled client inside a transaction would block every other request.
//
// Only login and enrollment accept a body without credentials, and theirs is
// kept small. Everything else must authenticate first, in its own short
// transaction, so anonymous clients cannot make the server buffer large bodies.
// route still performs the authoritative authentication and authorization.
//
// An unread, incomplete, or oversized body becomes empty. route then rejects and
// audits the request normally; a truncated body is never decoded.
func (s *Server) bufferBody(r *http.Request) {
	body := r.Body
	r.Body = http.NoBody
	if body == nil || (r.Method != "POST" && r.Method != "PUT") {
		return
	}
	limit := int64(maxBody)
	if r.URL.Path == "/api/v1/login" || r.URL.Path == "/api/v1/enroll" {
		limit = maxAnonymousBody
	} else if s.Store.Update(r.Context(), func(t storage.Tx) error {
		return authenticateBody(t, r)
	}) != nil {
		return
	}
	b, e := io.ReadAll(io.LimitReader(body, limit+1))
	if e != nil || int64(len(b)) > limit {
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
}

func authenticateBody(t storage.Tx, r *http.Request) error {
	var e error
	switch {
	case strings.HasPrefix(r.URL.Path, "/api/v1/admin/"):
		_, e = authenticateAdmin(t, r)
	case strings.HasPrefix(r.URL.Path, "/api/v1/write/"):
		_, e = authenticateWriter(t, r)
	default:
		e = errUnauth
	}
	return e
}
