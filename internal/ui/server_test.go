package ui

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestWorkspaceRoutes(t *testing.T) {
	const addr = "127.0.0.1:8765"
	h := handler(addr, fstest.MapFS{})
	for _, tc := range []struct {
		host, method, path string
		status             int
	}{
		{addr, "GET", "/", 200}, {addr, "GET", "/app.js", 200}, {"unrelated.test", "GET", "/", 403}, {addr, "POST", "/api/compare", 403},
	} {
		r := httptest.NewRequest(tc.method, "http://"+tc.host+tc.path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("%s %s: got %d", tc.method, tc.path, w.Code)
		}
	}
}

func TestUnknownDemoRejected(t *testing.T) {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	form.WriteField("baseline_demo", "missing.pcap")
	form.Close()
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/compare", &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	r.Header.Set("X-PacketAtlas", "compare")
	w := httptest.NewRecorder()
	handler(r.Host, fstest.MapFS{}).ServeHTTP(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "unknown baseline fixture") {
		t.Fatal(w.Result().Status, w.Body.String())
	}
}
