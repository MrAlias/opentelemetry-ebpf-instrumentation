// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/config"
)

type describingTracer struct{ resolvingTracer }

func (*describingTracer) ResolveLiveSignature(_ app.PID, function string) (config.DynamicFunctionSignature, error) {
	if function != "main.one" {
		return config.DynamicFunctionSignature{}, errors.New("not found")
	}
	return config.DynamicFunctionSignature{Source: "main.go:7"}, nil
}

func TestSignatureOverHTTP(t *testing.T) {
	m, _ := dynamicManager(t)
	selector := "/signature?service=" + url.QueryEscape(`[{"target_pids":[123]}]`)
	var got struct {
		Processes []ProcessSignature `json:"processes"`
	}
	getJSON(t, m, selector+"&function=main.one", &got)
	require.Len(t, got.Processes, 1)
	require.Contains(t, got.Processes[0].Error, "not available for this process")

	require.NoError(t, m.RegisterTarget(123, 1, &describingTracer{}, nil))
	getJSON(t, m, selector+"&function=main.one", &got)
	require.Equal(t, "main.go:7", got.Processes[0].Signature.Source)
	getJSON(t, m, selector+"&function=main.two", &got)
	require.Equal(t, "not found", got.Processes[0].Error)

	for _, query := range []string{"?function=main.one", strings.TrimPrefix(selector, "/signature")} {
		response := httptest.NewRecorder()
		m.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/dynamic-instrumentation/signature"+query, nil))
		require.Equal(t, http.StatusBadRequest, response.Code)
	}
}

func TestActionCapability(t *testing.T) {
	m, _ := dynamicManager(t)
	require.Equal(t, ActionCapability{Reason: ErrActionsDisabled.Error()}, m.ActionCapability())
	m.allowActions = true
	require.False(t, m.ActionCapability().Live)
	m.SetLiveActionCheck(func() error { return errors.New("old kernel") })
	require.Equal(t, ActionCapability{Allowed: true, Reason: "old kernel"}, m.ActionCapability())
	m.SetLiveActionCheck(func() error { return nil })
	require.Equal(t, ActionCapability{Allowed: true, Live: true}, m.ActionCapability())
}

func TestOtherWebsitesCannotUseTheAPI(t *testing.T) {
	m, _ := dynamicManager(t)
	send := func(site string) int {
		body := strings.NewReader(`{"service":[{"target_pids":[123]}],"spans":[{"name":"custom","on":{"function_span":"main.one"}}]}`)
		request := httptest.NewRequest(http.MethodPost, "/v1/dynamic-instrumentation/probes", body)
		if site != "" {
			request.Header.Set("Sec-Fetch-Site", site)
		}
		response := httptest.NewRecorder()
		m.Handler().ServeHTTP(response, request)
		return response.Code
	}
	require.Equal(t, http.StatusForbidden, send("cross-site"))
	require.Empty(t, m.rules)
	require.Equal(t, http.StatusOK, send("same-origin"))
	require.Equal(t, http.StatusOK, send(""), "clients other than browsers")
}

func TestWebInterfaceIsServed(t *testing.T) {
	m, _ := dynamicManager(t)
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, http.StatusOK, response.Code)
	require.Contains(t, response.Header().Get("Content-Type"), "text/html")
	require.Contains(t, response.Header().Get("Content-Security-Policy"), "script-src 'self'")
}
