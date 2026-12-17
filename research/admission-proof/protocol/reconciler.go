package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	proof "gharp.local/admissionproof"
)

type ContainerClaim struct {
	Name        string
	BoundAtUnix int64
}
type ReconcilerAdapter struct {
	sup       *Supervisor
	owner     Owner
	namespace string
}

func NewReconcilerAdapter(s *Supervisor, o Owner, namespace string) (*ReconcilerAdapter, error) {
	if !validOwner(o) {
		return nil, ErrStore
	}
	if _, err := NewCommandAdapter(s, namespace); err != nil {
		return nil, err
	}
	return &ReconcilerAdapter{s, o, namespace}, nil
}
func (a *ReconcilerAdapter) read(ctx context.Context, fn func(*state) error) error {
	return a.sup.Store.change(ctx, &a.owner, func(st *state) error {
		if st.AckEpoch != a.owner.Epoch || !st.NoUntrackedWork {
			return ErrQuarantined
		}
		return fn(st)
	})
}
func (a *ReconcilerAdapter) lookup(ctx context.Context, name string) (string, Key, error) {
	id, err := proof.JobIDFromName(a.namespace, name)
	if err != nil {
		return "", Key{}, ErrQuarantined
	}
	var code string
	var key Key
	err = a.read(ctx, func(st *state) error {
		r, ok := st.Receipts[id]
		if !ok {
			return ErrQuarantined
		}
		m := r.Manifest
		if m == nil && st.Held != nil && st.Held.Receipt.JobID == id {
			m = st.Held.Manifest
		}
		if m == nil || m.Namespace != a.namespace || m.Request.RunnerName != name {
			return ErrQuarantined
		}
		if r.State == "terminal" {
			code = "gone"
			return nil
		}
		if st.Held == nil || st.Held.Receipt.JobID != id || st.Held.Manifest == nil || st.Held.Manifest.Request.RunnerName != name {
			return ErrQuarantined
		}
		code = "present"
		key = st.Held.Key
		return nil
	})
	return code, key, err
}
func (a *ReconcilerAdapter) Inspect(ctx context.Context, name string) (bool, error) {
	code, _, err := a.lookup(ctx, name)
	return code == "present", err
}
func (a *ReconcilerAdapter) List(ctx context.Context, prefix string) ([]ContainerClaim, error) {
	if prefix != a.namespace {
		return nil, ErrQuarantined
	}
	out := []ContainerClaim{}
	err := a.read(ctx, func(st *state) error {
		for _, r := range st.Receipts {
			if r.LeaseID != "" && r.State != "terminal" && (st.Held == nil || st.Held.Receipt.JobID != r.Receipt.JobID) {
				return ErrQuarantined
			}
		}
		if st.Held == nil {
			return nil
		}
		l := st.Held
		r := st.Receipts[l.Receipt.JobID]
		if l.Manifest == nil || l.Manifest.Namespace != a.namespace || r.BoundAtUnix <= 0 {
			return ErrQuarantined
		}
		out = append(out, ContainerClaim{l.Manifest.Request.RunnerName, r.BoundAtUnix})
		return nil
	})
	return out, err
}
func (a *ReconcilerAdapter) Remove(ctx context.Context, name string) error {
	code, key, err := a.lookup(ctx, name)
	if err != nil {
		return err
	}
	if code == "gone" {
		return nil
	}
	return a.sup.drain(ctx, a.owner, &key, true)
}

type reconcileRequest struct {
	Version             int
	Operation, Argument string
}
type reconcileResponse struct {
	Version int
	Code    string
	Claims  []ContainerClaim
}

func NewReconcilerServer(c TransportConfig, a *ReconcilerAdapter) (*http.Server, error) {
	if !c.valid() || a == nil || a.sup == nil {
		return nil, ErrStore
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !authorizedPeer(c, r) {
			http.Error(w, "denied", 403)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/reconcile/v1" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "invalid", 400)
			return
		}
		var q reconcileRequest
		if strictFrame(r.Body, &q) != nil || q.Version != 1 || len(q.Argument) == 0 || len(q.Argument) > 4096 {
			http.Error(w, "invalid", 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), c.Timeout)
		defer cancel()
		out := reconcileResponse{Version: 1}
		var err error
		switch q.Operation {
		case "inspect":
			var present bool
			present, err = a.Inspect(ctx, q.Argument)
			out.Code = "gone"
			if present {
				out.Code = "present"
			}
		case "list":
			out.Claims, err = a.List(ctx, q.Argument)
			out.Code = "ok"
		case "remove":
			err = a.Remove(ctx, q.Argument)
			out.Code = "ok"
		default:
			err = ErrQuarantined
		}
		if err != nil {
			out = reconcileResponse{Version: 1, Code: "unavailable"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	return boundedServer(c, serverTLS(c), h), nil
}

type RemoteReconciler struct{ rpc *RemoteAgent }

func NewRemoteReconciler(endpoint string, c TransportConfig) (*RemoteReconciler, error) {
	rpc, err := NewRemoteAgent(endpoint, c)
	if err != nil {
		return nil, err
	}
	rpc.endpoint = endpoint + "/reconcile/v1"
	return &RemoteReconciler{rpc}, nil
}
func (c *RemoteReconciler) Close() { c.rpc.Close() }
func (c *RemoteReconciler) call(ctx context.Context, operation, arg string) (reconcileResponse, error) {
	var out reconcileResponse
	b, err := json.Marshal(reconcileRequest{1, operation, arg})
	if err != nil || len(b) > frameLimit {
		return out, ErrQuarantined
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.rpc.endpoint, io.NopCloser(bytes.NewReader(b)))
	if err != nil {
		return out, ErrQuarantined
	}
	req.ContentLength = int64(len(b))
	req.Header.Set("Content-Type", "application/json")
	response, err := c.rpc.client.Do(req)
	if err != nil {
		return out, ErrQuarantined
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || response.Header.Get("Content-Type") != "application/json" || strictFrame(response.Body, &out) != nil || out.Version != 1 || out.Code == "unavailable" {
		return reconcileResponse{}, ErrQuarantined
	}
	return out, nil
}

// RunReconcilerCommand implements only the three pinned CLI forms. It never
// executes Docker or falls back to another binary. Unknown state is exit 2.
func RunReconcilerCommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	unavailable := func() int { _, _ = fmt.Fprintln(stderr, "unavailable"); return 2 }
	op, arg := "", ""
	switch {
	case len(args) == 4 && args[0] == "inspect" && args[1] == "--type=container" && args[2] == "--format={{.Id}}":
		op, arg = "inspect", args[3]
	case len(args) == 6 && args[0] == "ps" && args[1] == "-a" && args[2] == "--filter" && strings.HasPrefix(args[3], "name=") && args[4] == "--format" && args[5] == "{{.Names}}|{{.CreatedAt}}":
		op, arg = "list", strings.TrimPrefix(args[3], "name=")
	case len(args) == 3 && args[0] == "rm" && args[1] == "-f":
		op, arg = "remove", args[2]
	default:
		return unavailable()
	}
	if getenv == nil || arg == "" || len(arg) > 4096 || strings.ContainsAny(arg, "\x00\r\n") {
		return unavailable()
	}
	endpoint, cfg, err := loadTransportEnv(getenv, "GHARP_RECONCILE_")
	if err != nil {
		return unavailable()
	}
	remote, err := NewRemoteReconciler(endpoint, cfg)
	if err != nil {
		return unavailable()
	}
	defer remote.Close()
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	response, err := remote.call(ctx, op, arg)
	if err != nil {
		return unavailable()
	}
	switch op {
	case "inspect":
		if response.Code == "present" {
			return 0
		}
		if response.Code == "gone" {
			_, _ = fmt.Fprintln(stderr, "No such object")
			return 1
		}
	case "remove":
		if response.Code == "ok" {
			return 0
		}
	case "list":
		if response.Code != "ok" || len(response.Claims) > 1 {
			return unavailable()
		}
		for _, claim := range response.Claims {
			if _, err := proof.JobIDFromName(arg, claim.Name); err != nil || claim.BoundAtUnix <= 0 || claim.BoundAtUnix > 253402300799 {
				return unavailable()
			}
		}
		for _, claim := range response.Claims {
			if _, err := fmt.Fprintf(stdout, "%s|%s\n", claim.Name, time.Unix(claim.BoundAtUnix, 0).UTC().Format("2006-01-02 15:04:05 -0700 MST")); err != nil {
				return unavailable()
			}
		}
		return 0
	}
	return unavailable()
}
