package ghapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSlotFreeAcceptsOnlyAClearFree(t *testing.T) {
	answer, status := "free", http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	free, err := SlotFree(server.URL + "/slot")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if !free(ctx) {
		t.Fatal("free read as held")
	}
	for _, c := range []struct {
		answer string
		status int
	}{{"held", 200}, {"free\n", 200}, {"", 200}, {"free", 503}} {
		answer, status = c.answer, c.status
		if free(ctx) {
			t.Fatal("read as free", c)
		}
	}
	server.Close()
	if free(ctx) {
		t.Fatal("unreachable broker read as free")
	}
	for _, bad := range []string{"", "https://127.0.0.1:1/slot", "http://192.0.2.1:1/slot", "http://localhost:1/slot", "http://127.0.0.1/slot", "http://127.0.0.1:1/other"} {
		if _, err := SlotFree(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}

// Only the registration token asks about the slot.
func TestHeldSlotRefusesOnlyRegistrationTokens(t *testing.T) {
	m, _, _ := setup(t)
	asked := 0
	m.free = func(context.Context) bool { asked++; return false }
	minted := do(m, http.MethodPost, "/app/installations/11/access_tokens", "jwt", "")
	if minted.Code != http.StatusCreated || asked != 0 {
		t.Fatal("token mint", minted.Code, asked)
	}
	w := do(m, http.MethodPost, "/repos/acme/one/actions/runners/registration-token", "read", "")
	if w.Code != http.StatusServiceUnavailable || asked != 1 || strings.Contains(w.Body.String(), "gharp-placeholder") {
		t.Fatal("registration token", w.Code, asked, w.Body)
	}
}
