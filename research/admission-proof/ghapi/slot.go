package ghapi

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// SlotFree asks the broker's slot endpoint, which must be plain HTTP on a
// loopback address. Anything but a clear "free" counts as held.
func SlotFree(endpoint string) (func(context.Context) bool, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "/slot" || u.RawQuery != "" || u.Fragment != "" || u.Port() == "" {
		return nil, errors.New("the slot URL must be http://<loopback>:<port>/slot")
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		return nil, errors.New("the slot URL must be a loopback address")
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context) bool {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return false
		}
		response, err := client.Do(r)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 16))
		return err == nil && response.StatusCode == http.StatusOK && string(body) == "free"
	}, nil
}
