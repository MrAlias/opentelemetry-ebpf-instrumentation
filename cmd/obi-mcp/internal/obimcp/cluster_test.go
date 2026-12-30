// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const testImage = "registry.test/obi:dev"

func namespace(name string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

func clusterNamespace() *corev1.Namespace {
	owned := namespace(defaultOBINamespace)
	owned.Labels = map[string]string{managedByLabel: managedByValue}
	return owned
}

func runningPod(name, app, node string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: defaultOBINamespace, UID: types.UID(name), Labels: ownedLabels(app)},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

// startCluster routes connections for a pod to the server of the same name.
func startCluster(t *testing.T, cfg KubernetesConfig, servers map[string]*httptest.Server, objects ...client.Object) (*kubeCluster, *mcp.ClientSession) {
	t.Helper()
	kubeClient := fake.NewClientBuilder().WithObjects(objects...).Build()
	dial := func(ctx context.Context, _, pod string, _ int) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", servers[pod].Listener.Addr().String())
	}
	cluster, err := newCluster(cfg, "test", kubeClient, dial)
	require.NoError(t, err)
	cluster.wait = 0
	return cluster, connectSession(t, (&service{obi: cluster, cluster: cluster}).server())
}

func TestClusterQueriesEveryReadyNode(t *testing.T) {
	_, first := startOBI(t)
	_, second := startOBI(t)
	tempo := httptest.NewServer(http.FileServer(http.Dir("testdata")))
	t.Cleanup(tempo.Close)
	crashing := runningPod("obi-c", obiName, "node-c")
	crashing.Status.ContainerStatuses = []corev1.ContainerStatus{{State: corev1.ContainerState{
		Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "not found"},
	}}}
	cluster, session := startCluster(t, KubernetesConfig{}, map[string]*httptest.Server{"obi-a": first, "obi-b": second, "tempo-a": tempo},
		runningPod("obi-a", obiName, "node-a"), runningPod("obi-b", obiName, "node-b"), crashing, runningPod("tempo-a", tempoName, "node-a"))

	listed := callToolOK[listServicesOutput](t, session, "list_services", nil)
	require.Len(t, listed.Services, 2)
	require.Equal(t, "node-a", listed.Services[0].OBI)
	require.Equal(t, "node-b", listed.Services[1].OBI)
	require.Equal(t, []OBIError{{OBI: "node-c", Error: "ImagePullBackOff: not found"}}, listed.OBIErrors)

	status := callToolOK[installationStatus](t, session, "installation_status", nil)
	require.True(t, status.Installed)
	require.False(t, status.Ready)
	require.Equal(t, traceStoreReady, status.TraceStore)

	response, err := cluster.tempoHTTPClient().Get("http://tempo/trace.json")
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusOK, response.StatusCode)
}

func TestStatusWaitsForTheOBIAPI(t *testing.T) {
	_, obi := startOBI(t)
	starting := httptest.NewServer(nil)
	starting.Close()
	_, session := startCluster(t, KubernetesConfig{}, map[string]*httptest.Server{"obi-a": obi, "obi-b": starting},
		runningPod("obi-a", obiName, "node-a"), runningPod("obi-b", obiName, "node-b"), runningPod("tempo-a", tempoName, "node-a"))

	status := callToolOK[installationStatus](t, session, "installation_status", nil)
	require.False(t, status.Ready)
	require.True(t, status.Nodes[0].Ready)
	require.False(t, status.Nodes[1].Ready)
	require.Contains(t, status.Nodes[1].Problem, "OBI does not answer yet")
}

func TestStatusShowsRemoval(t *testing.T) {
	_, obi := startOBI(t)
	leaving := clusterNamespace()
	leaving.Finalizers = []string{"test/hold"}
	leaving.Status.Conditions = []corev1.NamespaceCondition{
		{Type: corev1.NamespaceContentRemaining, Status: corev1.ConditionTrue, Message: "pods. has 1 resource instances"},
		{Type: corev1.NamespaceDeletionContentFailure, Status: corev1.ConditionFalse, Message: "All content successfully deleted"},
	}
	cluster, session := startCluster(t, KubernetesConfig{OBIImage: testImage}, map[string]*httptest.Server{"obi-a": obi},
		leaving, namespace("shop"), runningPod("obi-a", obiName, "node-a"), runningPod("tempo-a", tempoName, "node-a"))
	require.True(t, callToolOK[installationStatus](t, session, "installation_status", nil).Ready)

	removed := callToolOK[uninstallOutput](t, session, "uninstall_obi", nil).Status
	require.True(t, removed.Installed)
	require.True(t, removed.Removing)
	require.False(t, removed.Ready, "pods that still run are about to stop")
	require.Equal(t, "pods. has 1 resource instances", removed.Remaining)
	require.Contains(t, removed.NextStep, "wait_for removed")

	refused := callTool(t, session, "install_obi", map[string]any{"namespaces": []string{"shop"}})
	require.True(t, refused.IsError)
	require.Contains(t, resultText(refused), "still being deleted")

	for _, name := range []string{"obi-a", "tempo-a"} {
		require.NoError(t, cluster.client.Delete(t.Context(), runningPod(name, obiName, "")))
	}
	cluster.wait = time.Minute
	go func() {
		time.Sleep(statusWaitInterval / 2)
		var current corev1.Namespace
		if cluster.client.Get(t.Context(), client.ObjectKeyFromObject(leaving), &current) == nil {
			current.Finalizers = nil
			_ = cluster.client.Update(t.Context(), &current)
		}
	}()
	gone := callToolOK[installationStatus](t, session, "installation_status", map[string]any{"wait_for": waitForRemoved})
	require.False(t, gone.Installed)
	require.False(t, gone.Removing)
}

func TestWaitReturnsWhenNothingIsUnderWay(t *testing.T) {
	cluster, session := startCluster(t, KubernetesConfig{}, nil)
	cluster.wait = time.Minute
	for _, waitFor := range []string{waitForReady, waitForRemoved} {
		status := callToolOK[installationStatus](t, session, "installation_status", map[string]any{"wait_for": waitFor})
		require.False(t, status.Installed)
	}
	require.True(t, callTool(t, session, "installation_status", map[string]any{"wait_for": "lunch"}).IsError)
}

func TestRolloutFindsOldPods(t *testing.T) {
	set := appsv1.DaemonSet{Status: appsv1.DaemonSetStatus{DesiredNumberScheduled: 2, UpdatedNumberScheduled: 2}}
	wanted, updating := rollout([]appsv1.DaemonSet{set})
	require.Equal(t, int32(2), wanted)
	require.False(t, updating)

	set.Status.UpdatedNumberScheduled = 1
	_, updating = rollout([]appsv1.DaemonSet{set})
	require.True(t, updating)

	set.Spec.UpdateStrategy.Type = appsv1.OnDeleteDaemonSetStrategyType
	_, updating = rollout([]appsv1.DaemonSet{set})
	require.False(t, updating, "Kubernetes does not replace these pods on its own")
}

func TestClusterForgetsReplacedPods(t *testing.T) {
	_, obi := startOBI(t)
	pod := runningPod("obi-a", obiName, "node-a")
	cluster, session := startCluster(t, KubernetesConfig{}, map[string]*httptest.Server{"obi-a": obi}, pod)
	callToolOK[listServicesOutput](t, session, "list_services", nil)
	require.Len(t, cluster.http, 1)

	require.NoError(t, cluster.client.Delete(t.Context(), pod))
	result := callTool(t, session, "list_services", nil)
	require.True(t, result.IsError)
	require.Contains(t, resultText(result), "installation_status")
	require.Empty(t, cluster.http)
}

func TestInstallTools(t *testing.T) {
	tools := func(session *mcp.ClientSession) string {
		listed, err := session.ListTools(t.Context(), nil)
		require.NoError(t, err)
		var names []string
		for _, tool := range listed.Tools {
			names = append(names, tool.Name)
		}
		return strings.Join(names, " ")
	}
	_, observing := startCluster(t, KubernetesConfig{}, nil)
	require.Contains(t, tools(observing), "installation_status")
	require.NotContains(t, tools(observing), "install_obi")
	_, installing := startCluster(t, KubernetesConfig{OBIImage: testImage}, nil)
	require.Contains(t, tools(installing), "uninstall_obi")
	require.Contains(t, tools(installing), "install_obi")
}

func TestInstallAndUninstall(t *testing.T) {
	cluster, session := startCluster(t, KubernetesConfig{OBIImage: testImage}, nil, namespace("shop"), namespace("billing"))
	created := callToolOK[installOutput](t, session, "install_obi", map[string]any{"namespaces": []string{"shop"}})
	require.True(t, created.Status.Installed)
	require.False(t, created.Status.Ready)

	key := client.ObjectKey{Namespace: defaultOBINamespace, Name: obiName}
	var before appsv1.DaemonSet
	require.NoError(t, cluster.client.Get(t.Context(), key, &before))
	require.Equal(t, testImage, before.Spec.Template.Spec.Containers[0].Image)
	require.True(t, before.Spec.Template.Spec.HostPID)
	require.NoError(t, cluster.client.Get(t.Context(), client.ObjectKey{Namespace: defaultOBINamespace, Name: tempoName}, &appsv1.Deployment{}))

	callToolOK[installOutput](t, session, "install_obi", map[string]any{"namespaces": []string{"shop", "billing"}})
	var after appsv1.DaemonSet
	require.NoError(t, cluster.client.Get(t.Context(), key, &after))
	require.NotEqual(t, before.Spec.Template.Annotations, after.Spec.Template.Annotations, "new namespaces must restart OBI")

	var config corev1.ConfigMap
	require.NoError(t, cluster.client.Get(t.Context(), key, &config))
	var parsed struct {
		Discovery struct {
			Instrument []map[string]string `yaml:"instrument"`
		} `yaml:"discovery"`
		Dynamic struct {
			Address string `yaml:"listen_address"`
		} `yaml:"dynamic_instrumentation"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(config.Data[configFile]), &parsed))
	require.Equal(t, []map[string]string{{"k8s_namespace": "billing"}, {"k8s_namespace": "shop"}}, parsed.Discovery.Instrument)
	require.True(t, strings.HasPrefix(parsed.Dynamic.Address, "127.0.0.1:"), "the API must stay on loopback")

	removed := callToolOK[uninstallOutput](t, session, "uninstall_obi", nil)
	require.False(t, removed.Status.Removing)
	for _, object := range cluster.clusterScopedObjects() {
		err := cluster.client.Get(t.Context(), client.ObjectKeyFromObject(object), object)
		require.True(t, apierrors.IsNotFound(err), describeObject(object))
	}
	require.NoError(t, cluster.client.Get(t.Context(), client.ObjectKey{Name: "shop"}, &corev1.Namespace{}))
}

func TestInstallRunsProfilerNextToOBI(t *testing.T) {
	for _, image := range []string{"", DefaultProfilerImage} {
		cluster, _ := startCluster(t, KubernetesConfig{OBIImage: testImage, ProfilerImage: image}, nil)
		objects, err := cluster.obiObjects([]string{"shop"})
		require.NoError(t, err)
		config := objects[1].(*corev1.ConfigMap)
		pod := objects[2].(*appsv1.DaemonSet).Spec.Template.Spec
		if image == "" {
			require.Len(t, pod.Containers, 1)
			require.NotContains(t, config.Data, profilerConfigFile)
			continue
		}
		require.Len(t, pod.Containers, 2)
		require.Equal(t, image, pod.Containers[1].Image)
		require.Contains(t, config.Data[profilerConfigFile], "http://127.0.0.1:8089")
		for _, container := range pod.Containers {
			require.Contains(t, container.VolumeMounts, corev1.VolumeMount{Name: bpfVolume, MountPath: bpfPath})
		}
		require.Contains(t, pod.Containers[1].VolumeMounts, corev1.VolumeMount{Name: tracingVolume, MountPath: tracingPath, ReadOnly: true})
	}
}

func TestInstallWithTraceEndpointSkipsTempo(t *testing.T) {
	cluster, session := startCluster(t, KubernetesConfig{OBIImage: testImage, OTLPEndpoint: "http://collector:4317"}, nil, namespace("shop"))
	created := callToolOK[installOutput](t, session, "install_obi", map[string]any{"namespaces": []string{"shop"}})
	require.Equal(t, traceStoreExternal, created.Status.TraceStore)

	err := cluster.client.Get(t.Context(), client.ObjectKey{Namespace: defaultOBINamespace, Name: tempoName}, &appsv1.Deployment{})
	require.True(t, apierrors.IsNotFound(err))
}

func TestInstallAllowsActionsOnlyWhenEnabled(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		cluster, _ := startCluster(t, KubernetesConfig{OBIImage: testImage, AllowActions: allowed, InterpreterAgents: allowed}, nil)
		encoded, err := cluster.obiConfig([]string{"shop"})
		require.NoError(t, err)
		var parsed struct {
			Dynamic struct {
				AllowActions      bool `yaml:"allow_actions"`
				InterpreterAgents bool `yaml:"interpreter_agents"`
			} `yaml:"dynamic_instrumentation"`
		}
		require.NoError(t, yaml.Unmarshal([]byte(encoded), &parsed))
		require.Equal(t, allowed, parsed.Dynamic.AllowActions)
		require.Equal(t, allowed, parsed.Dynamic.InterpreterAgents)
	}
}

func TestInstallRejectsUnsafeRequests(t *testing.T) {
	cluster, session := startCluster(t, KubernetesConfig{OBIImage: testImage}, nil, namespace("shop"))
	for _, namespaces := range [][]string{{}, {"*"}, {"shop", "sh?p"}, {"missing"}} {
		result := callTool(t, session, "install_obi", map[string]any{"namespaces": namespaces})
		require.True(t, result.IsError, namespaces)
	}
	err := cluster.client.Get(t.Context(), client.ObjectKey{Name: defaultOBINamespace}, &corev1.Namespace{})
	require.True(t, apierrors.IsNotFound(err), "a rejected request must not create anything")
}

func TestInstallLeavesForeignObjectsAlone(t *testing.T) {
	foreignRole := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "obi-mcp-" + defaultOBINamespace}}
	for _, foreign := range []client.Object{namespace(defaultOBINamespace), foreignRole} {
		cluster, session := startCluster(t, KubernetesConfig{OBIImage: testImage}, nil, namespace("shop"), foreign)
		for _, tool := range []string{"install_obi", "uninstall_obi"} {
			arguments := map[string]any{}
			if tool == "install_obi" {
				arguments["namespaces"] = []string{"shop"}
			}
			result := callTool(t, session, tool, arguments)
			require.True(t, result.IsError)
			require.Contains(t, resultText(result), "was not created by this server")
		}
		require.NoError(t, cluster.client.Get(t.Context(), client.ObjectKeyFromObject(foreign), foreign))
	}
}

func TestInstallWithForeignTempoNeedsEndpoint(t *testing.T) {
	_, err := NewServer(Config{TempoURL: "http://tempo", Kubernetes: &KubernetesConfig{OBIImage: testImage}})
	require.ErrorContains(t, err, "OTLP endpoint")
}
