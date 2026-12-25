package ghapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// The only write the fallback timer (package fallback) can make: cancel one run
// or re-run it. The token covers one repository, never leaves this file and is
// not reachable through the mediator's HTTP routes.
var writeActions = map[string]string{"metadata": "read", "actions": "write"}

// ErrNotSent means a write failed before the request left: no token was
// obtained. Any other error from a write leaves its effect unknown.
var ErrNotSent = errors.New("request not sent")

// Response is GitHub's answer to one request, whatever its status.
type Response struct {
	Status int
	ETag   string
	Body   []byte
}

// Read makes one GET and reports the status, so that a caller can tell 304
// from a failure. It follows the same host, redirect and size rules as Call.
func (a *App) Read(ctx context.Context, pathAndQuery, bearer, etag string) (Response, error) {
	return a.exchange(ctx, http.MethodGet, pathAndQuery, bearer, etag)
}

// CancelRun asks GitHub to cancel one workflow run and returns its answer.
func (a *App) CancelRun(ctx context.Context, in Installation, runID int64) (Response, error) {
	return a.actOnRun(ctx, in, runID, "cancel")
}

// RerunRun re-runs one completed workflow run, whole or only its jobs that did
// not succeed.
func (a *App) RerunRun(ctx context.Context, in Installation, runID int64, failedOnly bool) (Response, error) {
	if failedOnly {
		return a.actOnRun(ctx, in, runID, "rerun-failed-jobs")
	}
	return a.actOnRun(ctx, in, runID, "rerun")
}

func (a *App) actOnRun(ctx context.Context, in Installation, runID int64, verb string) (Response, error) {
	if len(in.Repositories) != 1 || runID <= 0 {
		return Response{}, ErrNotSent
	}
	owner, name, _ := strings.Cut(in.Repositories[0].FullName, "/")
	if !ownerName.MatchString(owner) || !validRepo(name) {
		return Response{}, ErrNotSent
	}
	token, err := a.InstallationToken(ctx, in, writeActions)
	if err != nil {
		return Response{}, ErrNotSent
	}
	path := "/repos/" + owner + "/" + name + "/actions/runs/" + strconv.FormatInt(runID, 10) + "/" + verb
	return a.exchange(ctx, http.MethodPost, path, token.Value, "")
}

func (a *App) exchange(ctx context.Context, method, pathAndQuery, bearer, etag string) (Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, apiBase+pathAndQuery, bytes.NewReader(nil))
	if err != nil || !strings.HasPrefix(pathAndQuery, "/") || req.URL.Host != strings.TrimPrefix(apiBase, "https://") || req.URL.User != nil {
		return Response{}, ErrRefused
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "gharp")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return Response{}, ErrRefused
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, responseLimit+1))
	if err != nil || len(raw) > responseLimit {
		return Response{}, ErrRefused
	}
	return Response{resp.StatusCode, resp.Header.Get("ETag"), raw}, nil
}
