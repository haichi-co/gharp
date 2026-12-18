package ghapi_test

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gharp.local/admissionproof/ghapi"
	"gharp.local/admissionproof/ghrepo"
)

// One file drives both programs: the same bytes the broker loads configure the
// mediator, and an organization entry admits a repository the file never names.
func TestOneAllowlistDrivesMediator(t *testing.T) {
	const file = `{"appId":7,"orgs":[{"name":"acme","id":101}],"repos":[{"fullName":"solo/one","id":5}]}`
	a, err := ghrepo.ParseAllowlist(strings.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ghapi.New(ghapi.Config{AppID: a.AppID, Owner: a.AllowsOwner, Repo: a.AllowsName, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]int{
		// Allowed names get past the repository check and stop at the token (503).
		"/repos/acme/never-named/actions/runners": 503,
		"/repos/solo/one/actions/runners":         503,
		"/repos/solo/two/actions/runners":         403,
		"/repos/evil/one/actions/runners":         403,
	} {
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != want {
			t.Error(target, w.Code)
		}
	}
}
