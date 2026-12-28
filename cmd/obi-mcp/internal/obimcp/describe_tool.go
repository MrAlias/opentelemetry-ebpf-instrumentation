// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"context"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type describeFunctionInput struct {
	Service  Selector `json:"service" jsonschema:"processes to inspect; all of its fields must match"`
	Function string   `json:"function" jsonschema:"exact name from find_functions"`
}

// FunctionValue is one argument or result of a function.
type FunctionValue struct {
	Name      string `json:"name" jsonschema:"the name that captured values and actions use, such as arg0"`
	Parameter string `json:"parameter,omitempty" jsonschema:"name in the source code"`
	Type      string `json:"type"`
	Kind      string `json:"kind" jsonschema:"values an action accepts: bool, int, uint, string, decimal (a number that can have a fraction), any (JSON, or a string when it is not valid JSON), nilable (only zero), or float and opaque (none)"`
}

// FunctionSignature describes a function as it is compiled into a process.
type FunctionSignature struct {
	Source      string          `json:"source,omitempty" jsonschema:"file and line of the declaration"`
	Args        []FunctionValue `json:"args"`
	Results     []FunctionValue `json:"results"`
	CanFail     bool            `json:"can_fail" jsonschema:"whether an action can use skip.error to make the function fail"`
	LiveError   string          `json:"live_error,omitempty" jsonschema:"why an action can only be previewed"`
	ActionError string          `json:"action_error,omitempty" jsonschema:"why actions cannot change this function"`
}

type processSignature struct {
	PID         int                `json:"pid"`
	ServiceName string             `json:"service_name"`
	Signature   *FunctionSignature `json:"signature"`
	Error       string             `json:"error"`
}

// ProcessFunction is a function's signature in one process, because versions can differ during a rollout.
type ProcessFunction struct {
	OBI         string             `json:"obi"`
	PID         int                `json:"pid"`
	ServiceName string             `json:"service_name,omitempty"`
	Signature   *FunctionSignature `json:"signature,omitempty"`
	Error       string             `json:"error,omitempty"`
}

type describeFunctionOutput struct {
	Processes []ProcessFunction `json:"processes"`
	OBIErrors []OBIError        `json:"obi_errors,omitempty"`
}

func (s *service) addDescribeTool(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "describe_function",
		Description: "Show a function's arguments and results, where it is declared, and whether an action can change it or make it fail. Tells which source parameter a captured arg0 or return0 is. Does not attach anything.",
		Annotations: readOnly("Describe a function"),
	}, s.describeFunction)
}

func (s *service) describeFunction(ctx context.Context, _ *mcp.CallToolRequest, input describeFunctionInput) (*mcp.CallToolResult, describeFunctionOutput, error) {
	output := describeFunctionOutput{Processes: []ProcessFunction{}}
	if input.Service.empty() || input.Function == "" {
		return nil, output, errors.New("service and function are required")
	}
	results, failed, err := queryOBI(ctx, s.obi, func(client *obiClient) ([]processSignature, error) {
		return client.signatures(ctx, input.Service, input.Function)
	})
	if err != nil {
		return nil, output, err
	}
	output.OBIErrors = failed
	for _, result := range results {
		for _, process := range result.value {
			output.Processes = append(output.Processes, ProcessFunction{
				OBI: result.client.name, PID: process.PID, ServiceName: process.ServiceName,
				Signature: process.Signature, Error: process.Error,
			})
		}
	}
	if len(output.Processes) == 0 {
		return nil, output, errors.New("no process matches the service selector; use list_services")
	}
	return nil, output, nil
}
