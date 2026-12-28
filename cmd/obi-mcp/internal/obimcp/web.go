// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"go.opentelemetry.io/obi/pkg/liveprober/ui"
)

const (
	maxRuleBytes      = 1 << 20
	readHeaderTimeout = 10 * time.Second
)

// webInstance tells the web interface how to reach one OBI and what this server permits.
type webInstance struct {
	Name          string `json:"name"`
	Base          string `json:"base"`
	AllowActions  bool   `json:"allow_actions"`
	IncludeValues bool   `json:"include_values"`
}

type webServer struct {
	obi           obiSource
	allowActions  bool
	includeValues bool
}

// ServeWeb serves the web interface for every configured OBI until the context ends.
// It has no authentication and can use the cluster credentials of the user, so it
// accepts only loopback addresses.
func ServeWeb(ctx context.Context, cfg Config, address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("web interface address: %w", err)
	}
	if !isLoopback(host) {
		return fmt.Errorf("web interface address %q must be on localhost, because the page has no authentication", address)
	}
	s, err := newService(cfg)
	if err != nil {
		return err
	}
	web := &webServer{obi: s.obi, allowActions: cfg.AllowActions, includeValues: cfg.IncludeValues}
	server := &http.Server{Addr: address, Handler: web.handler(), ReadHeaderTimeout: readHeaderTimeout}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && address.IsLoopback()
}

func (s *webServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", ui.Handler())
	mux.HandleFunc("GET "+apiPrefix+"/instances", s.listInstances)
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		mux.HandleFunc(method+" /instances/{name}"+apiPrefix+"/{path...}", s.forward)
	}
	return http.NewCrossOriginProtection().Handler(requireLoopbackHost(mux))
}

// requireLoopbackHost refuses a foreign domain that resolves to this machine, which
// would make a malicious page look like this origin.
func requireLoopbackHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
		if !isLoopback(host) {
			webError(w, http.StatusForbidden, errors.New("open this page on localhost"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *webServer) listInstances(w http.ResponseWriter, r *http.Request) {
	clients, unavailable, err := s.obi.clients(r.Context())
	if err != nil && len(unavailable) == 0 {
		webError(w, http.StatusBadGateway, err)
		return
	}
	instances := make([]webInstance, 0, len(clients))
	for _, client := range clients {
		instances = append(instances, webInstance{
			Name:          client.name,
			Base:          "instances/" + url.PathEscape(client.name),
			AllowActions:  s.allowActions,
			IncludeValues: s.includeValues,
		})
	}
	webJSON(w, http.StatusOK, map[string]any{"instances": instances, "errors": unavailable})
}

func (s *webServer) forward(w http.ResponseWriter, r *http.Request) {
	client, err := s.client(r.Context(), r.PathValue("name"))
	if err != nil {
		webError(w, http.StatusBadGateway, err)
		return
	}
	if !s.allowActions {
		if err := refuseActions(r); err != nil {
			webError(w, http.StatusForbidden, err)
			return
		}
	}
	target, err := url.Parse(client.base + "/")
	if err != nil {
		webError(w, http.StatusBadGateway, err)
		return
	}
	_, path, _ := strings.Cut(r.URL.EscapedPath(), apiPrefix+"/")

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	proxy := &httputil.ReverseProxy{
		Transport: client.http.Transport,
		Rewrite: func(request *httputil.ProxyRequest) {
			query := request.In.URL.Query()
			if !s.includeValues {
				query.Set("values", "false")
			}
			request.Out.URL = target.JoinPath(apiPrefix, path)
			request.Out.URL.RawQuery = query.Encode()
			request.Out.Host = target.Host
			// This server checked the origin, which means nothing to OBI.
			request.Out.Header.Del("Origin")
			request.Out.Header.Del("Sec-Fetch-Site")
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) { webError(w, http.StatusBadGateway, err) },
	}
	proxy.ServeHTTP(w, r.WithContext(ctx))
}

func (s *webServer) client(ctx context.Context, name string) (*obiClient, error) {
	clients, _, err := s.obi.clients(ctx)
	if err != nil {
		return nil, err
	}
	for _, client := range clients {
		if client.name == name {
			return client, nil
		}
	}
	return nil, fmt.Errorf("OBI is not running on %s", name)
}

// refuseActions reads the rule in a request and puts it back when it has no action.
func refuseActions(r *http.Request) error {
	if r.Method != http.MethodPut {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRuleBytes))
	if err != nil {
		return err
	}
	var rule map[string]json.RawMessage
	if err := json.Unmarshal(body, &rule); err != nil {
		return fmt.Errorf("the rule is not a JSON object: %w", err)
	}
	for field := range rule {
		if strings.EqualFold(field, "actions") {
			return errors.New("start obi-mcp with -allow-actions to change services")
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	return nil
}

func webJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func webError(w http.ResponseWriter, status int, err error) {
	webJSON(w, status, map[string]string{"error": err.Error()})
}
