// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	apiPrefix        = "/v1/dynamic-instrumentation"
	maxResponseBytes = 64 << 20
	maxErrorBytes    = 512
)

// Selector holds the OBI discovery criteria that all have to match a process.
type Selector struct {
	OpenPorts      string `json:"open_ports,omitempty" jsonschema:"listening ports, such as 8080 or 8080-8089,9000"`
	ExePath        string `json:"exe_path,omitempty" jsonschema:"glob for the executable path, such as */checkout"`
	CmdArgs        string `json:"cmd_args,omitempty" jsonschema:"glob for the command line arguments"`
	TargetPIDs     []int  `json:"target_pids,omitempty" jsonschema:"host process IDs; does not follow a restarted process"`
	K8sNamespace   string `json:"k8s_namespace,omitempty" jsonschema:"glob for the Kubernetes namespace"`
	K8sPodName     string `json:"k8s_pod_name,omitempty" jsonschema:"glob for the pod name"`
	K8sServiceName string `json:"k8s_service_name,omitempty" jsonschema:"glob for the Kubernetes Service name"`
	K8sDeployment  string `json:"k8s_deployment_name,omitempty" jsonschema:"glob for the Deployment name"`
	K8sStatefulSet string `json:"k8s_statefulset_name,omitempty" jsonschema:"glob for the StatefulSet name"`
	K8sDaemonSet   string `json:"k8s_daemonset_name,omitempty" jsonschema:"glob for the DaemonSet name"`
	K8sReplicaSet  string `json:"k8s_replicaset_name,omitempty" jsonschema:"glob for the ReplicaSet name"`
	K8sJob         string `json:"k8s_job_name,omitempty" jsonschema:"glob for the Job name"`
	K8sCronJob     string `json:"k8s_cronjob_name,omitempty" jsonschema:"glob for the CronJob name"`
	K8sOwner       string `json:"k8s_owner_name,omitempty" jsonschema:"glob for the name of the workload that owns the pod"`
	K8sContainer   string `json:"k8s_container_name,omitempty" jsonschema:"glob for the container name"`
}

func (s *Selector) empty() bool {
	return len(s.TargetPIDs) == 0 && cmp.Or(s.OpenPorts, s.ExePath, s.CmdArgs, s.K8sNamespace, s.K8sPodName,
		s.K8sServiceName, s.K8sDeployment, s.K8sStatefulSet, s.K8sDaemonSet, s.K8sReplicaSet, s.K8sJob,
		s.K8sCronJob, s.K8sOwner, s.K8sContainer) == ""
}

type processInfo struct {
	PID              int    `json:"pid"`
	Executable       string `json:"executable"`
	ServiceName      string `json:"service_name"`
	ServiceNamespace string `json:"service_namespace"`
	Language         string `json:"language"`
	Ready            bool   `json:"ready"`

	Metadata map[string]string `json:"metadata"`
}

type processSymbols struct {
	PID      int      `json:"pid"`
	Language string   `json:"language"`
	Symbols  []string `json:"symbols"`
	// Names are readable forms of the mangled symbols.
	Names map[string]string `json:"names"`
	// OwnSymbols are the ones of the application. It is nil when OBI cannot tell.
	OwnSymbols []string `json:"own_symbols"`
	Error      string   `json:"error"`
}

// Probe is the attachment state of one function in one process.
type Probe struct {
	PID         int    `json:"pid"`
	Function    string `json:"function"`
	SpanName    string `json:"span_name"`
	ServiceName string `json:"service_name,omitempty"`
	Language    string `json:"language,omitempty"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
}

// ActionCondition compares an argument with a constant.
type ActionCondition struct {
	Arg   string `json:"arg" jsonschema:"argument name from describe_function, such as arg0"`
	Op    string `json:"op,omitempty" jsonschema:"equals (default), not_equals, greater_than or less_than; strings support the first two"`
	Value string `json:"value"`
}

// ActionSkip returns to the caller without running the function.
type ActionSkip struct {
	Returns []string `json:"returns,omitempty" jsonschema:"one value for each result, in order: a constant that fits the result's kind, an argument to pass through such as arg1, or zero for the empty value of the type"`
	Error   string   `json:"error,omitempty" jsonschema:"message of an error to fail with instead of returning; only when describe_function reports can_fail, and not together with returns"`
}

// Action changes how one function runs.
type Action struct {
	Name     string            `json:"name"`
	Function string            `json:"function"`
	When     []ActionCondition `json:"when,omitempty"`
	Skip     *ActionSkip       `json:"skip,omitempty"`
	SetArgs  map[string]string `json:"set_args,omitempty"`
	DryRun   bool              `json:"dry_run" jsonschema:"true for a preview, which changes nothing"`
	TTL      string            `json:"ttl,omitempty"`
}

// ActionResult is the state of an action in one process.
type ActionResult struct {
	PID         int    `json:"pid"`
	Function    string `json:"function,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
	DryRun      bool   `json:"dry_run"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	Calls       uint64 `json:"calls" jsonschema:"calls since the action was attached"`
	Matched     uint64 `json:"matched" jsonschema:"calls that were changed, or would be in a preview"`
}

type spanTarget struct {
	FunctionSpan string `json:"function_span"`
}

type spanRule struct {
	Name string     `json:"name"`
	On   spanTarget `json:"on"`
}

type ruleRequest struct {
	Service []Selector `json:"service"`
	Spans   []spanRule `json:"spans"`
}

type ruleState struct {
	ID        string  `json:"id"`
	Origin    string  `json:"origin"`
	ExpiresAt string  `json:"expires_at"`
	Probes    []Probe `json:"probes"`

	Service       json.RawMessage `json:"service"`
	Actions       []Action        `json:"actions"`
	ActionResults []ActionResult  `json:"action_results"`
}

type actionRequest struct {
	Service json.RawMessage `json:"service"`
	Actions []Action        `json:"actions"`
}

// actionState is the response to applying an action, which names its results differently from a rule listing.
type actionState struct {
	ID        string         `json:"id"`
	ExpiresAt string         `json:"expires_at"`
	Results   []ActionResult `json:"actions"`
}

// failure returns the reasons when the action could not attach to any process.
func (s *actionState) failure() error {
	var joined error
	for _, result := range s.Results {
		if result.Status != "error" {
			return nil
		}
		joined = errors.Join(joined, fmt.Errorf("PID %d: %s", result.PID, result.Error))
	}
	return joined
}

// obiClient talks to the dynamic instrumentation API of one OBI instance.
type obiClient struct {
	name string
	base string
	http *http.Client
}

func newOBIClient(rawURL string, client *http.Client) (*obiClient, error) {
	base, err := parseBaseURL(rawURL)
	if err != nil {
		return nil, err
	}
	return &obiClient{name: strings.TrimPrefix(strings.TrimPrefix(base, "http://"), "https://"), base: base, http: client}, nil
}

func parseBaseURL(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("%q must be an http or https URL", rawURL)
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func (c *obiClient) processes(ctx context.Context, selector *Selector) ([]processInfo, error) {
	query := url.Values{}
	if selector != nil && !selector.empty() {
		criteria, err := json.Marshal([]Selector{*selector})
		if err != nil {
			return nil, err
		}
		query.Set("service", string(criteria))
	}
	var response struct {
		Processes []processInfo `json:"processes"`
	}
	err := doJSON(ctx, c.http, http.MethodGet, c.base+apiPrefix+"/processes?"+query.Encode(), nil, &response)
	return response.Processes, err
}

func (c *obiClient) symbols(ctx context.Context, selector Selector) ([]processSymbols, error) {
	criteria, err := json.Marshal([]Selector{selector})
	if err != nil {
		return nil, err
	}
	var response struct {
		Processes []processSymbols `json:"processes"`
	}
	query := url.Values{"service": {string(criteria)}}
	err = doJSON(ctx, c.http, http.MethodGet, c.base+apiPrefix+"/symbols?"+query.Encode(), nil, &response)
	return response.Processes, err
}

func (c *obiClient) signatures(ctx context.Context, selector Selector, function string) ([]processSignature, error) {
	criteria, err := json.Marshal([]Selector{selector})
	if err != nil {
		return nil, err
	}
	var response struct {
		Processes []processSignature `json:"processes"`
	}
	query := url.Values{"service": {string(criteria)}, "function": {function}}
	err = doJSON(ctx, c.http, http.MethodGet, c.base+apiPrefix+"/signature?"+query.Encode(), nil, &response)
	return response.Processes, err
}

func (c *obiClient) rules(ctx context.Context) ([]ruleState, error) {
	var response struct {
		Rules []ruleState `json:"rules"`
	}
	err := doJSON(ctx, c.http, http.MethodGet, c.base+apiPrefix+"/rules", nil, &response)
	return response.Rules, err
}

func (c *obiClient) applyRule(ctx context.Context, id string, rule ruleRequest, ttl time.Duration) (ruleState, error) {
	var response ruleState
	query := url.Values{"ttl": {ttl.String()}}
	err := doJSON(ctx, c.http, http.MethodPut, c.ruleURL(id)+"?"+query.Encode(), rule, &response)
	return response, err
}

func (c *obiClient) applyAction(ctx context.Context, id string, service json.RawMessage, action Action, ttl time.Duration) (actionState, error) {
	var response actionState
	query := url.Values{"ttl": {ttl.String()}}
	request := actionRequest{Service: service, Actions: []Action{action}}
	err := doJSON(ctx, c.http, http.MethodPut, c.ruleURL(id)+"?"+query.Encode(), request, &response)
	return response, err
}

func (c *obiClient) deleteRule(ctx context.Context, id string) error {
	return doJSON(ctx, c.http, http.MethodDelete, c.ruleURL(id), nil, nil)
}

func (c *obiClient) ruleURL(id string) string {
	return c.base + apiPrefix + "/rules/" + url.PathEscape(id)
}

func doJSON(ctx context.Context, client *http.Client, method, target string, body, result any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	if response.StatusCode < 200 || response.StatusCode > 299 {
		message, _ := io.ReadAll(io.LimitReader(response.Body, maxErrorBytes))
		return fmt.Errorf("%s: %s", response.Status, strings.TrimSpace(string(message)))
	}
	if result == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponseBytes {
		return errors.New("response exceeds size limit")
	}
	return json.Unmarshal(data, result)
}
