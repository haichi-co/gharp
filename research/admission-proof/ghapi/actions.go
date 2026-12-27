package ghapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// The only writes the fallback timer (package fallback) can make: cancel one run
// or re-run it, and set or delete the repository variable GHARP_ROUTE. Each
// token covers one repository and one of the two permissions, never leaves this
// file and is not reachable through the mediator's HTTP routes.
var (
	writeActions   = map[string]string{"metadata": "read", "actions": "write"}
	writeVariables = map[string]string{"metadata": "read", "actions_variables": "write"}
)

// RouteVariable is the one repository variable gharp writes.
const RouteVariable = "GHARP_ROUTE"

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
	return a.exchange(ctx, http.MethodGet, pathAndQuery, bearer, etag, nil)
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
	if runID <= 0 {
		return Response{}, ErrNotSent
	}
	return a.write(ctx, in, writeActions, http.MethodPost, "/actions/runs/"+strconv.FormatInt(runID, 10)+"/"+verb, nil)
}

// SetRoute creates GHARP_ROUTE, or updates it when exists is true.
func (a *App) SetRoute(ctx context.Context, in Installation, value string, exists bool) (Response, error) {
	body, err := json.Marshal(map[string]string{"name": RouteVariable, "value": value})
	if err != nil {
		return Response{}, ErrNotSent
	}
	method, path := http.MethodPost, "/actions/variables"
	if exists {
		method, path = http.MethodPatch, path+"/"+RouteVariable
	}
	return a.write(ctx, in, writeVariables, method, path, body)
}

// DeleteRoute deletes GHARP_ROUTE.
func (a *App) DeleteRoute(ctx context.Context, in Installation) (Response, error) {
	return a.write(ctx, in, writeVariables, http.MethodDelete, "/actions/variables/"+RouteVariable, nil)
}

// write makes one request under the one repository of in.
func (a *App) write(ctx context.Context, in Installation, permissions map[string]string, method, suffix string, body []byte) (Response, error) {
	if len(in.Repositories) != 1 {
		return Response{}, ErrNotSent
	}
	owner, name, _ := strings.Cut(in.Repositories[0].FullName, "/")
	if !ownerName.MatchString(owner) || !validRepo(name) {
		return Response{}, ErrNotSent
	}
	token, err := a.InstallationToken(ctx, in, permissions)
	if err != nil {
		return Response{}, ErrNotSent
	}
	return a.exchange(ctx, method, "/repos/"+owner+"/"+name+suffix, token.Value, "", body)
}

func (a *App) exchange(ctx context.Context, method, pathAndQuery, bearer, etag string, body []byte) (Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, apiBase+pathAndQuery, bytes.NewReader(body))
	if err != nil || !strings.HasPrefix(pathAndQuery, "/") || req.URL.Host != strings.TrimPrefix(apiBase, "https://") || req.URL.User != nil {
		return Response{}, ErrRefused
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "gharp")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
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
