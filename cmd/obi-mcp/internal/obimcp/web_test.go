// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// webRequest is what reached the OBI behind the web interface.
type webRequest struct {
	method, path, values, body string
}

func startWeb(t *testing.T, cfg Config) (*httptest.Server, *[]webRequest) {
	var received []webRequest
	obi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		assert.Empty(t, r.Header.Get("Origin"))
		received = append(received, webRequest{r.Method, r.URL.Path, r.URL.Query().Get("values"), string(body)})
		webJSON(w, http.StatusOK, map[string]string{})
	}))
	t.Cleanup(obi.Close)
	cfg.OBIURLs = []string{obi.URL}
	s, err := newService(cfg)
	require.NoError(t, err)
	web := httptest.NewServer((&webServer{obi: s.obi, allowActions: cfg.AllowActions, includeValues: cfg.IncludeValues}).handler())
	t.Cleanup(web.Close)
	return web, &received
}

func webCall(t *testing.T, method, url, body string, prepare func(*http.Request)) (int, string) {
	request, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	require.NoError(t, err)
	if prepare != nil {
		prepare(request)
	}
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return response.StatusCode, string(answer)
}

func webInstances(t *testing.T, web *httptest.Server) []webInstance {
	status, body := webCall(t, http.MethodGet, web.URL+apiPrefix+"/instances", "", nil)
	require.Equal(t, http.StatusOK, status, body)
	var listed struct {
		Instances []webInstance `json:"instances"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &listed))
	return listed.Instances
}

func TestWebForwardsToTheListedInstance(t *testing.T) {
	web, received := startWeb(t, Config{AllowActions: true, IncludeValues: true})
	status, page := webCall(t, http.MethodGet, web.URL+"/", "", nil)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, page, "<title>")

	instances := webInstances(t, web)
	require.Len(t, instances, 1)
	require.True(t, instances[0].AllowActions)
	require.True(t, instances[0].IncludeValues)

	rule := `{"actions":[{"name":"a"}]}`
	status, body := webCall(t, http.MethodPut, web.URL+"/"+instances[0].Base+apiPrefix+"/rules/web-a", rule,
		func(r *http.Request) { r.Header.Set("Origin", web.URL) })
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, []webRequest{{http.MethodPut, apiPrefix + "/rules/web-a", "", rule}}, *received)
}

func TestWebKeepsValuesAndActionsOptIn(t *testing.T) {
	web, received := startWeb(t, Config{})
	base := web.URL + "/" + webInstances(t, web)[0].Base + apiPrefix

	status, body := webCall(t, http.MethodPut, base+"/rules/web-a", `{"Actions":[{"name":"a"}]}`, nil)
	require.Equal(t, http.StatusForbidden, status)
	require.Contains(t, body, "-allow-actions")
	require.Empty(t, *received)

	spans := `{"spans":[{"name":"a"}]}`
	status, body = webCall(t, http.MethodPut, base+"/rules/web-a", spans, nil)
	require.Equal(t, http.StatusOK, status, body)
	status, _ = webCall(t, http.MethodGet, base+"/calls?values=true", "", nil)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, spans, (*received)[0].body)
	require.Equal(t, "false", (*received)[1].values)
}

func TestWebRefusesOtherOrigins(t *testing.T) {
	web, received := startWeb(t, Config{AllowActions: true})
	base := web.URL + "/" + webInstances(t, web)[0].Base + apiPrefix

	status, _ := webCall(t, http.MethodDelete, base+"/rules/web-a", "",
		func(r *http.Request) { r.Header.Set("Origin", "https://attacker.example") })
	require.Equal(t, http.StatusForbidden, status)
	status, _ = webCall(t, http.MethodGet, base+"/rules", "",
		func(r *http.Request) { r.Host = "attacker.example:8088" })
	require.Equal(t, http.StatusForbidden, status)
	require.Empty(t, *received)

	require.ErrorContains(t, ServeWeb(t.Context(), Config{}, "0.0.0.0:8088"), "localhost")
}
