// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober // import "go.opentelemetry.io/obi/pkg/liveprober"

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"gopkg.in/yaml.v3"

	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
)

const maxRequestBytes = 64 << 10

func decodeRuleJSON(data []byte, value any) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("expected one request object")
	}
	return nil
}

func readRequest(w http.ResponseWriter, r *http.Request, value any) error {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		return err
	}
	return decodeRuleJSON(data, value)
}

func ruleResponse(rule ruleSnapshot) (map[string]any, error) {
	data, err := yaml.Marshal(rule.Definition)
	if err != nil {
		return nil, err
	}
	var definition map[string]any
	if err := yaml.Unmarshal(data, &definition); err != nil {
		return nil, err
	}
	// Compacting would hide meaningful empty values, such as an argument set to "".
	actions := definition["actions"]
	definition = compactMap(definition)
	response := map[string]any{
		"id":       rule.ID,
		"origin":   rule.Origin,
		"editable": rule.Editable,
		"service":  definition["service"],
		"spans":    definition["spans"],
		"probes":   nonNil(rule.Results),
	}
	if len(rule.Definition.Actions) > 0 {
		response["actions"] = actions
		response["action_results"] = rule.Actions
	}
	if rule.Definition.Instrument {
		response["instrument"] = true
		response["pids"] = nonNil(rule.PIDs)
	}
	addExpiry(response, rule.ExpiresAt)
	return response, nil
}

func addExpiry(response map[string]any, expiresAt time.Time) {
	if !expiresAt.IsZero() {
		response["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
	}
}

func queryTTL(r *http.Request) (time.Duration, error) {
	raw := r.URL.Query().Get("ttl")
	if raw == "" {
		return 0, nil
	}
	ttl, err := time.ParseDuration(raw)
	if err != nil {
		return 0, err
	}
	if ttl <= 0 {
		return 0, errors.New("ttl must be positive")
	}
	return ttl, nil
}

func compactMap(input map[string]any) map[string]any {
	result := make(map[string]any, len(input))
	for key, value := range input {
		value = compactValue(value)
		if !emptyValue(value) {
			result[key] = value
		}
	}
	return result
}

func compactValue(value any) any {
	switch value := value.(type) {
	case map[string]any:
		return compactMap(value)
	case []any:
		result := make([]any, len(value))
		for i := range value {
			result[i] = compactValue(value[i])
		}
		return result
	default:
		return value
	}
}

func emptyValue(value any) bool {
	switch value := value.(type) {
	case nil:
		return true
	case string:
		return value == ""
	case bool:
		return !value
	case int:
		return value == 0
	case uint64:
		return value == 0
	case map[string]any:
		return len(value) == 0
	case []any:
		return len(value) == 0
	default:
		return false
	}
}

func (m *Manager) dynamicRoutes(mux *http.ServeMux) {
	apply := func(w http.ResponseWriter, r *http.Request) {
		var rule config.DynamicInstrumentationRule
		if err := readRequest(w, r, &rule); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		ttl, err := queryTTL(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		id := r.PathValue("id")
		if id == "" {
			data, _ := yaml.Marshal(rule)
			sum := sha256.Sum256(data)
			id = hex.EncodeToString(sum[:16])
		}
		if _, err := m.ApplyRuleWithTTL(id, rule, ttl); err != nil {
			status := http.StatusUnprocessableEntity
			if errors.Is(err, ErrActionsDisabled) {
				status = http.StatusForbidden
			}
			writeError(w, status, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), m.requestTimeout)
		defer cancel()
		var results []ProbeResult
		var actions []ActionResult
		var statuses []string
		for {
			var updated <-chan struct{}
			results, updated = m.RuleResults(id)
			actions = m.ruleActions(id)
			statuses = resultStatuses(results, actions)
			if !slices.Contains(statuses, "pending") {
				break
			}
			select {
			case <-updated:
				continue
			case <-ctx.Done():
			}
			break
		}
		status := http.StatusOK
		switch {
		case slices.Contains(statuses, "pending"):
			status = http.StatusAccepted
		case slices.Contains(statuses, "error"):
			status = http.StatusMultiStatus
		}
		response := map[string]any{"id": id, "probes": nonNil(results)}
		if len(rule.Actions) > 0 {
			response["actions"] = actions
		}
		addExpiry(response, m.ruleExpiry(id))
		writeJSON(w, status, response)
	}
	mux.HandleFunc("POST /v1/dynamic-instrumentation/probes", apply)
	mux.HandleFunc("PUT /v1/dynamic-instrumentation/rules/{id}", apply)
	mux.HandleFunc("DELETE /v1/dynamic-instrumentation/rules/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := m.DeleteRule(r.PathValue("id")); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/dynamic-instrumentation/rules", func(w http.ResponseWriter, _ *http.Request) {
		rules := m.listRules()
		response := make([]map[string]any, 0, len(rules))
		for _, rule := range rules {
			value, err := ruleResponse(rule)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			response = append(response, value)
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": response})
	})
	mux.HandleFunc("GET /v1/dynamic-instrumentation/probes", func(w http.ResponseWriter, r *http.Request) {
		criteria, err := queryServiceCriteria(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"probes": m.ListFunctions(criteria)})
	})
	mux.HandleFunc("GET /v1/dynamic-instrumentation/actions", func(w http.ResponseWriter, r *http.Request) {
		criteria, err := queryServiceCriteria(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"actions": m.ListActions(criteria)})
	})
	mux.HandleFunc("GET /v1/dynamic-instrumentation/processes", func(w http.ResponseWriter, r *http.Request) {
		criteria, err := queryServiceCriteria(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"processes": m.ListProcesses(criteria)})
	})
	mux.HandleFunc("GET /v1/dynamic-instrumentation/symbols", func(w http.ResponseWriter, r *http.Request) {
		criteria, err := queryServiceCriteria(r)
		if err == nil && len(criteria) == 0 {
			err = errors.New("service selector is required")
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), m.requestTimeout)
		defer cancel()
		results := m.ListSymbols(ctx, criteria)
		status := http.StatusOK
		for _, result := range results {
			if result.Error != "" {
				status = http.StatusMultiStatus
				break
			}
		}
		writeJSON(w, status, map[string]any{"processes": results})
	})
	mux.HandleFunc("DELETE /v1/dynamic-instrumentation/probes", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Service  services.GlobDefinitionCriteria `yaml:"service"`
			Function string                          `yaml:"function"`
		}
		if err := readRequest(w, r, &request); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if err := m.DeleteFunctions(request.Service, request.Function); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// nonNil encodes the absence of probes as an empty JSON array.
func nonNil[T any](results []T) []T {
	if results == nil {
		return []T{}
	}
	return results
}

func resultStatuses(probes []ProbeResult, actions []ActionResult) []string {
	statuses := make([]string, 0, len(probes)+len(actions))
	for _, probe := range probes {
		statuses = append(statuses, probe.Status)
	}
	for _, action := range actions {
		statuses = append(statuses, action.Status)
	}
	return statuses
}

func queryServiceCriteria(r *http.Request) (services.GlobDefinitionCriteria, error) {
	var criteria services.GlobDefinitionCriteria
	if raw := r.URL.Query().Get("service"); raw != "" {
		if err := decodeRuleJSON([]byte(raw), &criteria); err != nil {
			return nil, err
		}
	}
	return criteria, criteria.Validate()
}
