// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	_ "k8s.io/client-go/plugin/pkg/client/auth" // authentication methods that a kubeconfig can name
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	defaultOBINamespace = "obi-mcp"
	defaultOBISelector  = nameLabel + "=" + obiName
	obiAPIPort          = 8089
)

// KubernetesConfig selects a cluster and the OBI pods in it.
type KubernetesConfig struct {
	// Context names a kubeconfig context. The current context is used when it is empty.
	Context string
	// Namespace holds the OBI pods, and everything that install_obi creates.
	Namespace string
	// Selector is a label selector for the OBI pods.
	Selector string
	// OBIImage enables install_obi. The image needs the dynamic instrumentation API.
	OBIImage string
	// ProfilerImage is the eBPF profiler that install_obi runs next to OBI. Empty leaves it out.
	ProfilerImage string
	// OTLPEndpoint receives the traces of an installed OBI. Without it, install_obi also installs Tempo.
	OTLPEndpoint string
	// ExternalTraces reports that traces are read from Config.TempoURL.
	ExternalTraces bool
	// AllowActions lets an installed OBI change how functions execute.
	AllowActions bool
	// InterpreterAgents lets an installed OBI load an agent into Python, Ruby and .NET processes, which their spans and actions need.
	InterpreterAgents bool
}

type podDialFunc func(ctx context.Context, namespace, pod string, port int) (net.Conn, error)

// kubeCluster finds and manages OBI on a Kubernetes cluster.
type kubeCluster struct {
	cfg      KubernetesConfig
	context  string
	selector labels.Selector
	client   client.Client
	dial     podDialFunc
	// wait limits how long a tool waits for OBI to be installed or removed.
	wait time.Duration

	mu   sync.Mutex
	http map[types.UID]*http.Client
}

func connectCluster(cfg KubernetesConfig) (*kubeCluster, error) {
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(), &clientcmd.ConfigOverrides{CurrentContext: cfg.Context},
	)
	config, err := loader.ClientConfig()
	if err != nil {
		return nil, err
	}
	raw, err := loader.RawConfig()
	if err != nil {
		return nil, err
	}
	kubeClient, err := client.New(config, client.Options{})
	if err != nil {
		return nil, err
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	dialer := &podDialer{config: config, client: clientset}
	return newCluster(cfg, cmp.Or(cfg.Context, raw.CurrentContext, "in-cluster"), kubeClient, dialer.dial)
}

func newCluster(cfg KubernetesConfig, contextName string, kubeClient client.Client, dial podDialFunc) (*kubeCluster, error) {
	cfg.Namespace = cmp.Or(cfg.Namespace, defaultOBINamespace)
	cfg.Selector = cmp.Or(cfg.Selector, defaultOBISelector)
	selector, err := labels.Parse(cfg.Selector)
	if err != nil {
		return nil, fmt.Errorf("OBI pod selector: %w", err)
	}
	return &kubeCluster{
		cfg: cfg, context: contextName, selector: selector, client: kubeClient, dial: dial, wait: maxToolWait,
		http: map[types.UID]*http.Client{},
	}, nil
}

func (k *kubeCluster) pods(ctx context.Context, selector labels.Selector) ([]corev1.Pod, error) {
	var pods corev1.PodList
	err := k.client.List(ctx, &pods, client.InNamespace(k.cfg.Namespace), client.MatchingLabelsSelector{Selector: selector})
	if err != nil {
		return nil, fmt.Errorf("listing pods in namespace %s: %w", k.cfg.Namespace, err)
	}
	return pods.Items, nil
}

func (k *kubeCluster) clients(ctx context.Context) ([]*obiClient, []OBIError, error) {
	pods, err := k.pods(ctx, k.selector)
	if err != nil {
		return nil, nil, err
	}
	var clients []*obiClient
	var unavailable []OBIError
	current := map[types.UID]bool{}
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil {
			continue
		}
		if problem := podProblem(pod); problem != "" {
			unavailable = append(unavailable, OBIError{OBI: podNode(pod), Error: problem})
			continue
		}
		current[pod.UID] = true
		clients = append(clients, k.obiClient(pod))
	}
	k.forgetOtherPods(current)
	if len(clients) == 0 {
		return nil, unavailable, fmt.Errorf("no running OBI pod in namespace %s of cluster %s; check installation_status", k.cfg.Namespace, k.context)
	}
	return clients, unavailable, nil
}

func (k *kubeCluster) obiClient(pod *corev1.Pod) *obiClient {
	return &obiClient{name: podNode(pod), base: "http://" + pod.Name, http: k.podHTTPClient(pod)}
}

func (k *kubeCluster) podHTTPClient(pod *corev1.Pod) *http.Client {
	k.mu.Lock()
	defer k.mu.Unlock()
	if existing := k.http[pod.UID]; existing != nil {
		return existing
	}
	namespace, name := pod.Namespace, pod.Name
	created := forwardingHTTPClient(func(ctx context.Context) (net.Conn, error) {
		return k.dial(ctx, namespace, name, obiAPIPort)
	})
	k.http[pod.UID] = created
	return created
}

func (k *kubeCluster) forgetOtherPods(current map[types.UID]bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for uid, httpClient := range k.http {
		if !current[uid] {
			httpClient.CloseIdleConnections()
			delete(k.http, uid)
		}
	}
}

// tempoHTTPClient looks the pod up on every connection, so it survives a restarted Tempo.
func (k *kubeCluster) tempoHTTPClient() *http.Client {
	return forwardingHTTPClient(func(ctx context.Context) (net.Conn, error) {
		pods, err := k.pods(ctx, labels.SelectorFromSet(ownedLabels(tempoName)))
		if err != nil {
			return nil, err
		}
		for i := range pods {
			if pods[i].DeletionTimestamp == nil && podProblem(&pods[i]) == "" {
				return k.dial(ctx, pods[i].Namespace, pods[i].Name, tempoQueryPort)
			}
		}
		return nil, errors.New("no running trace backend; check installation_status")
	})
}

func forwardingHTTPClient(dial func(context.Context) (net.Conn, error)) *http.Client {
	return &http.Client{Timeout: requestTimeout, Transport: &http.Transport{
		DialContext:     func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		IdleConnTimeout: requestTimeout,
	}}
}

func podNode(pod *corev1.Pod) string {
	return cmp.Or(pod.Spec.NodeName, "unscheduled pod "+pod.Name)
}

// podProblem returns why a pod cannot serve requests, or an empty string when it can.
func podProblem(pod *corev1.Pod) string {
	for i := range pod.Status.ContainerStatuses {
		state := &pod.Status.ContainerStatuses[i].State
		switch {
		case state.Waiting != nil:
			return joinReason(state.Waiting.Reason, state.Waiting.Message)
		case state.Terminated != nil:
			return joinReason(state.Terminated.Reason, state.Terminated.Message)
		}
	}
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodScheduled && condition.Status == corev1.ConditionFalse {
			return joinReason(condition.Reason, condition.Message)
		}
		if condition.Type == corev1.PodReady && condition.Status == corev1.ConditionFalse && pod.Status.Phase == corev1.PodRunning {
			return joinReason("NotReady", condition.Message)
		}
	}
	if pod.Status.Phase != corev1.PodRunning {
		return cmp.Or(string(pod.Status.Phase), string(corev1.PodPending))
	}
	return ""
}

func joinReason(reason, message string) string {
	if message == "" {
		return reason
	}
	return reason + ": " + message
}
