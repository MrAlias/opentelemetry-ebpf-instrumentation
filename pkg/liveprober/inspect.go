// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober // import "go.opentelemetry.io/obi/pkg/liveprober"

import (
	"context"
	"errors"
	"net/http"
	"os"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
)

type signatureResolver interface {
	ResolveLiveSignature(app.PID, string) (config.DynamicFunctionSignature, error)
}

// ProcessSignature describes one function as it is compiled into one process.
type ProcessSignature struct {
	PID              int                              `json:"pid"`
	ServiceName      string                           `json:"service_name"`
	ServiceNamespace string                           `json:"service_namespace"`
	Language         string                           `json:"language,omitempty"`
	Signature        *config.DynamicFunctionSignature `json:"signature,omitempty"`
	Error            string                           `json:"error,omitempty"`
}

// ActionCapability separates what the operator permits from what the kernel can do.
type ActionCapability struct {
	Allowed bool `json:"allowed"`
	// Live is false when only dry runs work.
	Live   bool   `json:"live"`
	Reason string `json:"reason,omitempty"`
}

// Instance is one OBI that the web interface controls.
type Instance struct {
	Name string `json:"name"`
	// Base is the path that prefixes the API of the instance.
	Base string `json:"base"`
}

// SetLiveActionCheck sets how to find out whether actions can change a process on this host.
func (m *Manager) SetLiveActionCheck(check func() error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.liveActions = check
}

func (m *Manager) ActionCapability() ActionCapability {
	m.mu.Lock()
	allowed, check := m.allowActions, m.liveActions
	m.mu.Unlock()

	if !allowed {
		return ActionCapability{Reason: ErrActionsDisabled.Error()}
	}
	if check == nil {
		return ActionCapability{Allowed: true, Reason: "live actions are not available"}
	}
	if err := check(); err != nil {
		return ActionCapability{Allowed: true, Reason: err.Error()}
	}
	return ActionCapability{Allowed: true, Live: true}
}

func (m *Manager) ListSignatures(ctx context.Context, criteria services.GlobDefinitionCriteria, function string) []ProcessSignature {
	queries := m.symbolQueries(criteria)
	results := make([]ProcessSignature, 0, len(queries))
	for i := range queries {
		process := &queries[i].result
		result := ProcessSignature{
			PID: process.PID, ServiceName: process.ServiceName, ServiceNamespace: process.ServiceNamespace,
			Language: process.Language,
		}
		signature, err := m.resolveSignature(ctx, &queries[i], function)
		if err != nil {
			result.Error = err.Error()
		} else {
			result.Signature = &signature
		}
		results = append(results, result)
	}
	return results
}

func (m *Manager) resolveSignature(ctx context.Context, query *symbolQuery, function string) (config.DynamicFunctionSignature, error) {
	if query.result.Error != "" {
		return config.DynamicFunctionSignature{}, errors.New(query.result.Error)
	}
	resolver, ok := query.resolver.(signatureResolver)
	if !ok {
		return config.DynamicFunctionSignature{}, errors.New("signatures are not available for this process")
	}
	if err := m.checkIdentity(ctx, query); err != nil {
		return config.DynamicFunctionSignature{}, err
	}
	signature, err := resolver.ResolveLiveSignature(app.PID(query.result.PID), function)
	return signature, errors.Join(err, m.checkIdentity(ctx, query))
}

func (m *Manager) inspectionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/dynamic-instrumentation/instances", func(w http.ResponseWriter, _ *http.Request) {
		host, _ := os.Hostname()
		writeJSON(w, http.StatusOK, map[string]any{"instances": []Instance{{Name: host}}})
	})
	mux.HandleFunc("GET /v1/dynamic-instrumentation/capabilities", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"actions": m.ActionCapability()})
	})
	mux.HandleFunc("GET /v1/dynamic-instrumentation/calls", func(w http.ResponseWriter, r *http.Request) {
		criteria, err := queryServiceCriteria(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		functions := m.ListCalls(criteria, r.URL.Query().Get("function"))
		if r.URL.Query().Get("values") == "false" {
			withoutValues(functions)
		}
		writeJSON(w, http.StatusOK, map[string]any{"functions": functions})
	})
	mux.HandleFunc("GET /v1/dynamic-instrumentation/profile", func(w http.ResponseWriter, r *http.Request) {
		criteria, err := queryServiceCriteria(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"processes": m.ListProfiles(criteria), "profiler_active": m.ProfilerActive()})
	})
	mux.HandleFunc("GET /v1/dynamic-instrumentation/signature", func(w http.ResponseWriter, r *http.Request) {
		criteria, err := queryServiceCriteria(r)
		function := r.URL.Query().Get("function")
		if err == nil && (len(criteria) == 0 || function == "") {
			err = errors.New("service selector and function are required")
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), m.requestTimeout)
		defer cancel()
		writeJSON(w, http.StatusOK, map[string]any{"processes": m.ListSignatures(ctx, criteria, function)})
	})
}
