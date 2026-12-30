// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func (k *kubeCluster) addTools(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "installation_status",
		Description: "Show which cluster this server is connected to and whether OBI runs on each of its nodes, with the reason when it does not. Set wait_for instead of calling it repeatedly.",
		Annotations: readOnly("Installation status"),
	}, k.statusTool)
	if k.cfg.OBIImage == "" {
		return
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "install_obi",
		Description: "Install OBI on every node of the cluster as a privileged DaemonSet that observes the given namespaces, with a temporary trace store unless a trace endpoint is configured. Ask the user before you call it. Calling it again replaces the namespace list and restarts OBI, which drops active instrumentation. Waits up to 50 seconds until OBI is ready.",
		Annotations: &mcp.ToolAnnotations{Title: "Install OBI", DestructiveHint: new(false), IdempotentHint: true, OpenWorldHint: new(false)},
	}, k.installTool)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "uninstall_obi",
		Description: "Remove everything that install_obi created, including the traces in its trace store. Does not touch an OBI that was installed another way. Waits up to 50 seconds until Kubernetes has deleted it all, which can take longer.",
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
	Installed    bool         `json:"installed" jsonschema:"stays true until everything is deleted"`
	Removing     bool         `json:"removing,omitempty" jsonschema:"Kubernetes is deleting OBI; there is no need to uninstall again"`
	Remaining    string       `json:"remaining,omitempty" jsonschema:"what Kubernetes still has to delete, or why it cannot"`
	Updating     bool         `json:"updating,omitempty" jsonschema:"Kubernetes is replacing OBI pods that have an old configuration"`
	Ready        bool         `json:"ready" jsonschema:"whether OBI runs on every node that should have it and traces can be read"`
	WantedNodes  int32        `json:"wanted_nodes,omitempty"`
	Nodes        []NodeStatus `json:"nodes"`
	TraceStore   string       `json:"trace_store" jsonschema:"ready, external, not installed, or why the installed store does not run"`
	NextStep     string       `json:"next_step,omitempty"`
}

const (
	waitForReady   = "ready"
	waitForRemoved = "removed"

	statusWaitInterval = 2 * time.Second
)

type noInput struct{}

type statusInput struct {
	WaitFor string `json:"wait_for,omitempty" jsonschema:"ready after install_obi, or removed after uninstall_obi: wait up to 50 seconds for it"`
}

func (k *kubeCluster) statusTool(ctx context.Context, _ *mcp.CallToolRequest, input statusInput) (*mcp.CallToolResult, installationStatus, error) {
	switch input.WaitFor {
	case "", waitForReady, waitForRemoved:
	default:
		return nil, installationStatus{Nodes: []NodeStatus{}}, fmt.Errorf("wait_for must be %s or %s", waitForReady, waitForRemoved)
	}
	status, err := k.waitForStatus(ctx, input.WaitFor, k.wait)
	return nil, status, err
}

// waitForStatus returns early when nothing is under way that would lead to the awaited state.
func (k *kubeCluster) waitForStatus(ctx context.Context, waitFor string, limit time.Duration) (installationStatus, error) {
	status, err := poll(ctx, limit, statusWaitInterval, func() (installationStatus, bool, error) {
		status, err := k.status(ctx)
		switch waitFor {
		case waitForReady:
			return status, status.Ready || status.Removing || !status.Installed, err
		case waitForRemoved:
			return status, !status.Removing, err
		default:
			return status, true, err
		}
	})
	status.NextStep = status.nextStep()
	return status, err
}

func (s *installationStatus) nextStep() string {
	switch {
	case s.Removing:
		return "Kubernetes is still deleting OBI. Call installation_status with wait_for removed."
	case !s.Installed:
		return "OBI is not installed in this namespace, and nothing of it is left there."
	case !s.Ready:
		return "OBI is not ready. Read the problems of the nodes and the trace store. If it is only starting, call installation_status with wait_for ready."
	default:
		return "OBI is ready. Call list_services."
	}
}

func (k *kubeCluster) status(ctx context.Context) (installationStatus, error) {
	status := installationStatus{Cluster: k.context, OBINamespace: k.cfg.Namespace, Nodes: []NodeStatus{}}
	pods, err := k.pods(ctx, k.selector)
	if err != nil {
		return status, err
	}
	status.Nodes = k.nodeStatuses(ctx, pods)
	allReady := !slices.ContainsFunc(status.Nodes, func(node NodeStatus) bool { return !node.Ready })
	sets, err := k.daemonSets(ctx)
	if err != nil {
		return status, err
	}
	status.WantedNodes, status.Updating = rollout(sets)
	if status.Removing, status.Remaining, err = k.removal(ctx); err != nil {
		return status, err
	}
	if status.TraceStore, err = k.traceStore(ctx); err != nil {
		return status, err
	}
	status.Updating = status.Updating && !status.Removing
	status.Installed = len(sets) > 0 || len(status.Nodes) > 0 || status.Removing
	tracesReady := status.TraceStore == traceStoreReady || status.TraceStore == traceStoreExternal
	status.Ready = len(status.Nodes) > 0 && allReady && len(status.Nodes) >= int(status.WantedNodes) && tracesReady &&
		!status.Updating && !status.Removing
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

func (k *kubeCluster) daemonSets(ctx context.Context) ([]appsv1.DaemonSet, error) {
	var sets appsv1.DaemonSetList
	err := k.client.List(ctx, &sets, client.InNamespace(k.cfg.Namespace), client.MatchingLabelsSelector{Selector: k.selector})
	if err != nil {
		return nil, fmt.Errorf("listing DaemonSets in namespace %s: %w", k.cfg.Namespace, err)
	}
	return sets.Items, nil
}

// rollout returns on how many nodes OBI should run, and whether pods with an old configuration still have
// to be replaced. The count stays zero until Kubernetes has processed a new DaemonSet.
func rollout(sets []appsv1.DaemonSet) (wanted int32, updating bool) {
	for i := range sets {
		set := &sets[i]
		wanted += set.Status.DesiredNumberScheduled
		if set.Spec.UpdateStrategy.Type == appsv1.OnDeleteDaemonSetStrategyType {
			continue
		}
		updating = updating || set.Status.ObservedGeneration < set.Generation ||
			set.Status.UpdatedNumberScheduled < set.Status.DesiredNumberScheduled
	}
	return wanted, updating
}

// removal reports whether Kubernetes is deleting the namespace of OBI, and what is left in it.
func (k *kubeCluster) removal(ctx context.Context) (bool, string, error) {
	var namespace corev1.Namespace
	err := k.client.Get(ctx, client.ObjectKey{Name: k.cfg.Namespace}, &namespace)
	// Observing OBI does not need the permission to read namespaces.
	if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
		return false, "", nil
	}
	if err != nil {
		return false, "", fmt.Errorf("reading namespace %s: %w", k.cfg.Namespace, err)
	}
	if namespace.DeletionTimestamp == nil {
		return false, "", nil
	}
	var remaining []string
	for _, condition := range namespace.Status.Conditions {
		if condition.Status == corev1.ConditionTrue {
			remaining = append(remaining, condition.Message)
		}
	}
	return true, strings.Join(remaining, "; "), nil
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
	Status installationStatus `json:"status"`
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
	started := time.Now()
	if err := k.install(ctx, slices.Compact(slices.Sorted(slices.Values(input.Namespaces)))); err != nil {
		return nil, installOutput{}, err
	}
	status, err := k.waitForStatus(ctx, waitForReady, k.wait-time.Since(started))
	return nil, installOutput{Status: status}, err
}

type uninstallOutput struct {
	Removes string             `json:"removes"`
	Status  installationStatus `json:"status" jsonschema:"installed is false once everything is gone"`
}

func (k *kubeCluster) uninstallTool(ctx context.Context, _ *mcp.CallToolRequest, _ noInput) (*mcp.CallToolResult, uninstallOutput, error) {
	started := time.Now()
	if err := k.uninstall(ctx); err != nil {
		return nil, uninstallOutput{}, err
	}
	status, err := k.waitForStatus(ctx, waitForRemoved, k.wait-time.Since(started))
	return nil, uninstallOutput{Removes: "namespace " + k.cfg.Namespace + " and the OBI cluster role", Status: status}, err
}
