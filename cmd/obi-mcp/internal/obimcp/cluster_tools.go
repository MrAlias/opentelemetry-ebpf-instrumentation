// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func (k *kubeCluster) addTools(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "installation_status",
		Description: "Show which cluster this server is connected to and whether OBI runs on each of its nodes, with the reason when it does not.",
		Annotations: readOnly("Installation status"),
	}, k.statusTool)
	if k.cfg.OBIImage == "" {
		return
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "install_obi",
		Description: "Install OBI on every node of the cluster as a privileged DaemonSet that observes the given namespaces, with a temporary trace store unless a trace endpoint is configured. Ask the user before you call it. Calling it again replaces the namespace list and restarts OBI, which drops active instrumentation.",
		Annotations: &mcp.ToolAnnotations{Title: "Install OBI", DestructiveHint: new(false), IdempotentHint: true, OpenWorldHint: new(false)},
	}, k.installTool)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "uninstall_obi",
		Description: "Remove everything that install_obi created, including the traces in its trace store. Does not touch an OBI that was installed another way.",
		Annotations: &mcp.ToolAnnotations{Title: "Uninstall OBI", DestructiveHint: new(true), IdempotentHint: true, OpenWorldHint: new(false)},
	}, k.uninstallTool)
}

// NodeStatus is the state of the OBI pod on one node.
type NodeStatus struct {
	Node    string `json:"node"`
	Pod     string `json:"pod"`
	Ready   bool   `json:"ready"`
	Problem string `json:"problem,omitempty"`
}

type installationStatus struct {
	Cluster      string       `json:"cluster" jsonschema:"kubeconfig context"`
	OBINamespace string       `json:"obi_namespace"`
	Installed    bool         `json:"installed"`
	Ready        bool         `json:"ready" jsonschema:"whether OBI runs on every node that should have it and traces can be read"`
	WantedNodes  int32        `json:"wanted_nodes,omitempty"`
	Nodes        []NodeStatus `json:"nodes"`
	TraceStore   string       `json:"trace_store" jsonschema:"ready, external, not installed, or why the installed store does not run"`
}

type noInput struct{}

func (k *kubeCluster) statusTool(ctx context.Context, _ *mcp.CallToolRequest, _ noInput) (*mcp.CallToolResult, installationStatus, error) {
	status, err := k.status(ctx)
	return nil, status, err
}

func (k *kubeCluster) status(ctx context.Context) (installationStatus, error) {
	status := installationStatus{Cluster: k.context, OBINamespace: k.cfg.Namespace, Nodes: []NodeStatus{}}
	pods, err := k.pods(ctx, k.selector)
	if err != nil {
		return status, err
	}
	status.Nodes = k.nodeStatuses(ctx, pods)
	allReady := !slices.ContainsFunc(status.Nodes, func(node NodeStatus) bool { return !node.Ready })
	installed, wanted, err := k.daemonSets(ctx)
	if err != nil {
		return status, err
	}
	status.WantedNodes = wanted
	if status.TraceStore, err = k.traceStore(ctx); err != nil {
		return status, err
	}
	status.Installed = installed || len(status.Nodes) > 0
	tracesReady := status.TraceStore == traceStoreReady || status.TraceStore == traceStoreExternal
	status.Ready = len(status.Nodes) > 0 && allReady && len(status.Nodes) >= int(status.WantedNodes) && tracesReady
	return status, nil
}

// nodeStatuses also asks OBI itself, because Kubernetes cannot probe an API on the pod's loopback interface.
func (k *kubeCluster) nodeStatuses(ctx context.Context, pods []corev1.Pod) []NodeStatus {
	nodes := []NodeStatus{}
	var clients []*obiClient
	var running []int
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil {
			continue
		}
		problem := podProblem(pod)
		if problem == "" {
			clients = append(clients, k.obiClient(pod))
			running = append(running, len(nodes))
		}
		nodes = append(nodes, NodeStatus{Node: podNode(pod), Pod: pod.Name, Ready: problem == "", Problem: problem})
	}
	answers := queryAll(clients, func(obi *obiClient) ([]processInfo, error) { return obi.processes(ctx, nil) })
	for i, answer := range answers {
		if answer.err != nil {
			node := &nodes[running[i]]
			node.Ready, node.Problem = false, "OBI does not answer yet: "+answer.err.Error()
		}
	}
	return nodes
}

// daemonSets reports whether OBI has a DaemonSet with the selected labels, and on how many nodes it should run.
// The count stays zero until Kubernetes has processed a new DaemonSet.
func (k *kubeCluster) daemonSets(ctx context.Context) (bool, int32, error) {
	var sets appsv1.DaemonSetList
	err := k.client.List(ctx, &sets, client.InNamespace(k.cfg.Namespace), client.MatchingLabelsSelector{Selector: k.selector})
	if err != nil {
		return false, 0, fmt.Errorf("listing DaemonSets in namespace %s: %w", k.cfg.Namespace, err)
	}
	var wanted int32
	for i := range sets.Items {
		wanted += sets.Items[i].Status.DesiredNumberScheduled
	}
	return len(sets.Items) > 0, wanted, nil
}

const (
	traceStoreReady        = "ready"
	traceStoreExternal     = "external"
	traceStoreNotInstalled = "not installed"
)

func (k *kubeCluster) traceStore(ctx context.Context) (string, error) {
	if k.cfg.OTLPEndpoint != "" || k.cfg.ExternalTraces {
		return traceStoreExternal, nil
	}
	pods, err := k.pods(ctx, labels.SelectorFromSet(ownedLabels(tempoName)))
	if err != nil {
		return "", err
	}
	state := traceStoreNotInstalled
	for i := range pods {
		if pods[i].DeletionTimestamp != nil {
			continue
		}
		if state = podProblem(&pods[i]); state == "" {
			return traceStoreReady, nil
		}
	}
	return state, nil
}

type installInput struct {
	Namespaces []string `json:"namespaces" jsonschema:"namespaces whose services OBI should observe; exact names, at least one"`
}

type installOutput struct {
	Status   installationStatus `json:"status"`
	NextStep string             `json:"next_step"`
}

func (k *kubeCluster) installTool(ctx context.Context, _ *mcp.CallToolRequest, input installInput) (*mcp.CallToolResult, installOutput, error) {
	if len(input.Namespaces) == 0 {
		return nil, installOutput{}, errors.New("namespaces must list at least one namespace")
	}
	// OBI reads these as globs, and an installation must not observe more than was asked for.
	for _, namespace := range input.Namespaces {
		if problems := validation.IsDNS1123Label(namespace); len(problems) != 0 {
			return nil, installOutput{}, fmt.Errorf("%q is not a namespace name", namespace)
		}
	}
	if err := k.install(ctx, slices.Compact(slices.Sorted(slices.Values(input.Namespaces)))); err != nil {
		return nil, installOutput{}, err
	}
	status, err := k.status(ctx)
	return nil, installOutput{Status: status, NextStep: "Poll installation_status until it is ready, then list_services."}, err
}

type uninstallOutput struct {
	Cluster string `json:"cluster"`
	Removed string `json:"removed"`
}

func (k *kubeCluster) uninstallTool(ctx context.Context, _ *mcp.CallToolRequest, _ noInput) (*mcp.CallToolResult, uninstallOutput, error) {
	if err := k.uninstall(ctx); err != nil {
		return nil, uninstallOutput{}, err
	}
	return nil, uninstallOutput{Cluster: k.context, Removed: "namespace " + k.cfg.Namespace + " and the OBI cluster role"}, nil
}
