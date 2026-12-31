package budget

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/ghapi"
)

var now = time.Date(2030, 3, 15, 12, 0, 0, 0, time.UTC)

// repos answers lookups: true is public, false private, an absent name fails
// with err.
type repos struct {
	public map[string]bool
	err    error
	calls  map[string]int
}

func (r *repos) Public(_ context.Context, name string) (bool, error) {
	r.calls[strings.ToLower(name)]++
	if public, ok := r.public[strings.ToLower(name)]; ok {
		return public, nil
	}
	return false, r.err
}

type reader struct {
	path string
	resp ghapi.Response
	err  error
}

func (r *reader) Read(_ context.Context, path, _, _ string) (ghapi.Response, error) {
	r.path = path
	return r.resp, r.err
}

const report = `{"usageItems":[
 {"date":"2030-03-01","product":"actions","sku":"Actions Linux","quantity":500,"unitType":"Minutes","pricePerUnit":0.006,"grossAmount":3,"discountAmount":3,"netAmount":0,"organizationName":"example-org","repositoryName":"private-a"},
 {"date":"2030-03-02","product":"Actions","sku":"Actions Linux","quantity":100,"unitType":"minutes","grossAmount":0.6,"repositoryName":"Private-A"},
 {"date":"2030-03-02","product":"actions","unitType":"Minutes","grossAmount":100,"discountAmount":100,"repositoryName":"public-b"},
 {"date":"2030-03-03","product":"actions","unitType":"Minutes","grossAmount":2,"repositoryName":"example-org/gone-c"},
 {"date":"2030-03-03","product":"actions","sku":"Actions storage","unitType":"GigabyteHours","grossAmount":50,"repositoryName":"private-d"},
 {"date":"2030-03-03","product":"packages","unitType":"Minutes","grossAmount":50,"repositoryName":"private-d"}
]}`

func TestFetchCountsPrivateAndMissingRepositories(t *testing.T) {
	seen := &repos{map[string]bool{"example-org/private-a": false, "example-org/public-b": true}, ErrNotFound, map[string]int{}}
	api := &reader{resp: ghapi.Response{Status: http.StatusOK, Body: []byte(report)}}
	got, err := Fetch(context.Background(), api, Defaults(), Account{Login: "example-org"}, "bearer", seen, now)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Reading{"2030-03", 5.6, 12, Under}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	if api.path != "/organizations/example-org/settings/billing/usage?year=2030&month=3" {
		t.Error(api.path)
	}
	if len(seen.calls) != 3 || seen.calls["example-org/private-a"] != 1 {
		t.Errorf("lookups: %v", seen.calls)
	}
}

func TestFetchFailures(t *testing.T) {
	ok := ghapi.Response{Status: http.StatusOK, Body: []byte(report)}
	broken := errors.New("lookup broke")
	for name, test := range map[string]struct {
		api    reader
		lookup error
	}{
		"transport":     {reader{err: broken}, ErrNotFound},
		"status":        {reader{resp: ghapi.Response{Status: http.StatusForbidden, Body: []byte(report)}}, ErrNotFound},
		"no items":      {reader{resp: ghapi.Response{Status: http.StatusOK, Body: []byte(`{"message":"x"}`)}}, ErrNotFound},
		"lookup failed": {reader{resp: ok}, broken},
	} {
		seen := &repos{map[string]bool{}, test.lookup, map[string]int{}}
		if got, err := Fetch(context.Background(), &test.api, Defaults(), Account{Login: "example-user", Personal: true}, "b", seen, now); err == nil {
			t.Errorf("%s: %+v, want an error", name, got)
		}
		if !strings.HasPrefix(test.api.path, "/users/example-user/settings/") {
			t.Errorf("%s: %s", name, test.api.path)
		}
	}
}

func TestParseReportRefusesOtherShapes(t *testing.T) {
	for _, body := range []string{
		``, `[]`, `{}`, `{"usageItems":null}`, `{"usageItems":{}}`, `{"UsageItems":[]}`,
		`{"usageItems":[{"unitType":"Minutes","grossAmount":1}]}`,
		`{"usageItems":[{"product":"actions","grossAmount":1}]}`,
		`{"usageItems":[{"product":"actions","unitType":"Minutes"}]}`,
		`{"usageItems":[{"product":"actions","unitType":"Minutes","grossAmount":"1"}]}`,
	} {
		if _, err := ParseReport([]byte(body)); err == nil {
			t.Errorf("%q was accepted", body)
		}
	}
	if items, err := ParseReport([]byte(`{"usageItems":[]}`)); err != nil || len(items) != 0 {
		t.Error(items, err)
	}
}

func TestBoundaries(t *testing.T) {
	c := Defaults()
	c.Accounts["example-org"] = 18
	// Ten items of 0.9 and of 1.2 add up to just under 9 and 12 in binary.
	var nine, twelve float64
	for range 10 {
		nine, twelve = nine+0.9, twelve+1.2
	}
	for _, test := range []struct {
		login string
		used  float64
		want  State
	}{
		{"other", 0, Under}, {"other", 8.999, Under}, {"other", nine, Near}, {"other", 9, Near},
		{"other", 11.999, Near}, {"other", twelve, Over}, {"other", 12, Over}, {"other", 40, Over},
		{"Example-Org", 13.499, Under}, {"Example-Org", 13.5, Near}, {"Example-Org", 18, Over},
	} {
		if got := c.Reading(test.login, "2030-03", test.used).State; got != test.want {
			t.Errorf("%s %v: %s, want %s", test.login, test.used, got, test.want)
		}
	}
}

func TestAdvance(t *testing.T) {
	read := func(month string, state State) *Reading { return &Reading{month, 1, 12, state} }
	record := func(state State, age time.Duration) Record {
		return Record{Month: "2030-03", State: state, Used: 1, Included: 12, ReadAt: now.Add(-age)}
	}
	april := time.Date(2030, 4, 1, 0, 0, 0, 0, time.UTC)
	for name, test := range map[string]struct {
		previous    Record
		reading     *Reading
		at          time.Time
		stored, act State
	}{
		"first read":                {Record{}, read("2030-03", Under), now, Under, Under},
		"never read":                {Record{}, nil, now, "", Near},
		"moves up":                  {record(Under, time.Hour), read("2030-03", Over), now, Over, Over},
		"latest read wins":          {record(Over, time.Hour), read("2030-03", Under), now, Under, Under},
		"failure keeps":             {record(Under, time.Hour), nil, now, Under, Under},
		"not yet stale":             {record(Under, 24*time.Hour-time.Second), nil, now, Under, Under},
		"stale":                     {record(Under, 24*time.Hour), nil, now, Under, Near},
		"stale over stays over":     {record(Over, 48*time.Hour), nil, now, Over, Over},
		"read ends staleness":       {record(Under, 48*time.Hour), read("2030-03", Under), now, Under, Under},
		"new month resets":          {record(Over, time.Hour), read("2030-04", Under), april, Under, Under},
		"new month unread":          {record(Over, time.Hour), nil, april, "", Near},
		"report of the last month":  {record(Over, time.Hour), read("2030-03", Over), april, "", Near},
		"month is counted in UTC":   {record(Over, time.Hour), nil, april.Add(-time.Minute).In(time.FixedZone("east", 3600)), Over, Over},
		"failed read is not a read": {record(Near, 30*time.Hour), nil, now, Near, Near},
	} {
		next, act := Advance(test.previous, test.reading, test.at)
		if next.State != test.stored || act != test.act || next.Month != Month(test.at) {
			t.Errorf("%s: stored %q in %s, act %q", name, next.State, next.Month, act)
		}
		if test.reading == nil && next.Month == test.previous.Month && next != test.previous {
			t.Errorf("%s: a failure changed the record: %+v", name, next)
		}
	}
}

func TestRaisedAllowanceTakesEffect(t *testing.T) {
	config := Defaults()
	before := config.Reading("example-org", "2030-03", 13)
	record, act := Advance(Record{}, &before, now)
	if act != Over {
		t.Fatalf("13 of 12: %q", act)
	}
	config.IncludedUSD = 18
	after := config.Reading("example-org", "2030-03", 13)
	if record, act = Advance(record, &after, now.Add(time.Hour)); record.State != Under || act != Under {
		t.Errorf("13 of 18: stored %q, act %q", record.State, act)
	}
}

func TestRecordSurvivesJSON(t *testing.T) {
	want, _ := Advance(Record{}, &Reading{"2030-03", 9.5, 12, Near}, now)
	raw, err := json.Marshal(want)
	var got Record
	if err != nil || json.Unmarshal(raw, &got) != nil || got != want {
		t.Errorf("%s: %+v, want %+v", raw, got, want)
	}
}

// Sandboxes share the included compute amount, whatever the repository.
func TestSandboxComputeCounts(t *testing.T) {
	items, err := ParseReport([]byte(`{"usageItems":[
 {"product":"actions","sku":"actions_linux","unitType":"Minutes","grossAmount":8},
 {"product":"sandbox","sku":"sandbox_linux","unitType":"Seconds","grossAmount":3,"repositoryName":"public-b"},
 {"product":"Sandbox","sku":"Sandbox memory","unitType":"GiB-seconds","grossAmount":2},
 {"product":"sandbox","sku":"sandbox_snapshot","unitType":"GigabyteHours","grossAmount":50}]}`))
	if err != nil {
		t.Fatal(err)
	}
	used, err := Used(context.Background(), "example-org", items, nil)
	if err != nil || used != 13 {
		t.Fatalf("used %v, %v", used, err)
	}
	if _, err = ParseReport([]byte(`{"usageItems":[{"product":"sandbox","sku":"sandbox_linux","unitType":"Seconds"}]}`)); err == nil {
		t.Error("a sandbox item without an amount was accepted")
	}
}
