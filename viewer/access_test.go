package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Stored passwords and the database copy that holds them need a session.
func TestSecretRoutesNeedASession(t *testing.T) {
	server := &Server{password: "fixture", sessions: map[string]Session{}}
	mux := http.NewServeMux()
	server.registerSecretRoutes(mux)
	for _, path := range []string{"/api/credentials?global=true", "/api/backup"} {
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s without a session: %d", path, response.Code)
		}
	}
}

func TestViewerListensOnlyLocallyUnlessAsked(t *testing.T) {
	if got := listenAddress(defaultHost, 8080); got != "127.0.0.1:8080" {
		t.Errorf("default address %q", got)
	}
	if got := listenAddress("::1", 8080); got != "[::1]:8080" {
		t.Errorf("IPv6 address %q", got)
	}
}
