package broker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"gharp.local/admissionproof/protocol"
)

// The endpoint answers one word and nothing else.
func TestSlotHandlerSaysOnlyHeldOrFree(t *testing.T) {
	store, err := protocol.Provision(context.Background(), filepath.Join(t.TempDir(), "broker.db"), "broker-1")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ask := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		slotHandler(store).ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	if w := ask(http.MethodGet, "/slot"); w.Code != http.StatusOK || w.Body.String() != "free" {
		t.Fatal(w.Code, w.Body)
	}
	for _, c := range [][2]string{{http.MethodPost, "/slot"}, {http.MethodGet, "/"}, {http.MethodGet, "/launch/v1"}} {
		if w := ask(c[0], c[1]); w.Code != http.StatusNotFound {
			t.Fatal(c, w.Code)
		}
	}
	_ = store.Close()
	if w := ask(http.MethodGet, "/slot"); w.Code != http.StatusServiceUnavailable {
		t.Fatal("unreadable journal answered", w.Code, w.Body)
	}
}
