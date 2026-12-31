package budget

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gharp.local/admissionproof/ghapi"
)

var (
	// ErrNotFound is what Visibility returns for a repository that does not
	// exist or cannot be read.
	ErrNotFound = errors.New("repository not found")

	errReport = errors.New("GitHub did not give a usable usage report")
	loginName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
)

// Visibility tells whether the repository "owner/name" is public.
type Visibility interface {
	Public(ctx context.Context, fullName string) (bool, error)
}

// Reader makes one GET; *ghapi.App is one.
type Reader interface {
	Read(ctx context.Context, pathAndQuery, bearer, etag string) (ghapi.Response, error)
}

// Account is an organization, or a user when Personal is set.
type Account struct {
	Login    string
	Personal bool
}

// Item is one line of the detailed usage report, with the fields used here.
type Item struct {
	Product     string   `json:"product"`
	SKU         string   `json:"sku"`
	UnitType    string   `json:"unitType"`
	GrossAmount *float64 `json:"grossAmount"`
	Repository  string   `json:"repositoryName"`
}

// ParseReport reads the answer of .../settings/billing/usage. An answer of
// another shape is an error: read as no usage, it would look like "under".
func ParseReport(body []byte) ([]Item, error) {
	var report struct {
		Items *[]Item `json:"usageItems"`
	}
	if ghapi.DecodeResponse(body, &report, "usageItems") != nil || report.Items == nil {
		return nil, errReport
	}
	for _, item := range *report.Items {
		if item.Product == "" || item.UnitType == "" || item.counts() && item.GrossAmount == nil {
			return nil, errReport
		}
	}
	return *report.Items, nil
}

// counts reports whether the item draws on the included compute amount, which
// Actions minutes and Copilot's cloud sandboxes share.
func (i Item) counts() bool {
	return strings.EqualFold(i.Product, "actions") && strings.EqualFold(i.UnitType, "minutes") || i.sandbox()
}

// sandbox reports whether the item is sandbox compute or memory, in whatever
// unit. Snapshots are storage. An unknown sandbox SKU counts: too high a sum
// only sends jobs to gharp early.
func (i Item) sandbox() bool {
	return strings.EqualFold(i.Product, "sandbox") && !strings.Contains(strings.ToLower(i.SKU), "snapshot")
}

// Used adds up the gross amount of the account's sandboxes, and of its Actions
// minutes outside public repositories. A repository that is not found is counted; any other failed
// lookup fails the whole sum.
func Used(ctx context.Context, login string, items []Item, visibility Visibility) (float64, error) {
	public := map[string]bool{}
	var used float64
	for _, item := range items {
		if !item.counts() || item.GrossAmount == nil {
			continue
		}
		if item.Repository != "" && !item.sandbox() {
			name := item.Repository
			if !strings.Contains(name, "/") {
				name = login + "/" + name
			}
			key := strings.ToLower(name)
			free, known := public[key]
			if !known {
				var err error
				if free, err = visibility.Public(ctx, name); errors.Is(err, ErrNotFound) {
					free = false
				} else if err != nil {
					return 0, fmt.Errorf("visibility of %s: %w", name, err)
				}
				public[key] = free
			}
			if free {
				continue
			}
		}
		used += *item.GrossAmount
	}
	return used, nil
}

// Fetch reads and classifies the usage of the month that now is in.
func Fetch(ctx context.Context, api Reader, c Config, account Account, bearer string, visibility Visibility, now time.Time) (Reading, error) {
	if !loginName.MatchString(account.Login) {
		return Reading{}, errReport
	}
	scope := "/organizations/"
	if account.Personal {
		scope = "/users/"
	}
	month := now.UTC()
	path := scope + account.Login + "/settings/billing/usage?year=" + strconv.Itoa(month.Year()) + "&month=" + strconv.Itoa(int(month.Month()))
	resp, err := api.Read(ctx, path, bearer, "")
	if err != nil {
		return Reading{}, err
	}
	if resp.Status != http.StatusOK {
		return Reading{}, &ghapi.StatusError{Status: resp.Status}
	}
	items, err := ParseReport(resp.Body)
	if err != nil {
		return Reading{}, err
	}
	used, err := Used(ctx, account.Login, items, visibility)
	if err != nil {
		return Reading{}, err
	}
	return c.Reading(account.Login, Month(now), used), nil
}
