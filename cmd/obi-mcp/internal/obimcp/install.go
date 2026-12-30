// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// DefaultProfilerImage is a release that reads the trace context that OBI shares.
const DefaultProfilerImage = "otel/opentelemetry-collector-ebpf-profiler:0.167.0@sha256:03ac5a8e7efb99236b110e52327d5c3c43b789f3e67d7505fb7c0c68f15bc7d1"

const (
	obiName   = "obi"
	tempoName = "tempo"

	profilerName       = "profiler"
	profilerConfigFile = "profiler.yaml"
	bpfVolume          = "bpf"
	bpfPath            = "/sys/fs/bpf"
	tracingVolume      = "tracing"
	tracingPath        = "/sys/kernel/tracing"

	nameLabel      = "app.kubernetes.io/name"
	managedByLabel = "app.kubernetes.io/managed-by"
	managedByValue = "obi-mcp"
	podSecurity    = "pod-security.kubernetes.io/enforce"
	configHash     = "obi-mcp/config-hash"

	tempoImage     = "grafana/tempo:3.0.0@sha256:78439f7f7cf3c97122846c13a832e060c6c7ef67dcc814dccf0a5f3f78393a93"
	tempoQueryPort = 3200
	tempoOTLPPort  = 4317

	configMountPath = "/etc/obi-mcp"
	configFile      = "config.yaml"
	tempoDataPath   = "/var/tempo"
)

type yamlMap = map[string]any

func ownedLabels(name string) map[string]string {
	return map[string]string{nameLabel: name, managedByLabel: managedByValue}
}

// clusterObjectName keeps installations in different namespaces apart.
func (k *kubeCluster) clusterObjectName() string { return "obi-mcp-" + k.cfg.Namespace }

func (k *kubeCluster) namespacedMeta(name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: name, Namespace: k.cfg.Namespace, Labels: ownedLabels(name)}
}

// clusterScopedObjects are the objects whose names could collide with somebody else's.
func (k *kubeCluster) clusterScopedObjects() []client.Object {
	namespaceLabels := ownedLabels(obiName)
	namespaceLabels[podSecurity] = "privileged"
	meta := metav1.ObjectMeta{Name: k.clusterObjectName(), Labels: ownedLabels(obiName)}
	readOnly := []string{"get", "list", "watch"}
	return []client.Object{
		&corev1.Namespace{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
			ObjectMeta: metav1.ObjectMeta{Name: k.cfg.Namespace, Labels: namespaceLabels},
		},
		&rbacv1.ClusterRole{
			TypeMeta:   metav1.TypeMeta{APIVersion: rbacv1.SchemeGroupVersion.String(), Kind: "ClusterRole"},
			ObjectMeta: meta,
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"pods", "services", "nodes"}, Verbs: readOnly},
				{APIGroups: []string{"apps"}, Resources: []string{"replicasets"}, Verbs: readOnly},
			},
		},
		&rbacv1.ClusterRoleBinding{
			TypeMeta:   metav1.TypeMeta{APIVersion: rbacv1.SchemeGroupVersion.String(), Kind: "ClusterRoleBinding"},
			ObjectMeta: meta,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: meta.Name},
			Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: obiName, Namespace: k.cfg.Namespace}},
		},
	}
}

func (k *kubeCluster) obiObjects(namespaces []string) ([]client.Object, error) {
	config, err := k.obiConfig(namespaces)
	if err != nil {
		return nil, err
	}
	template := podTemplate(obiName, config)
	template.Spec.ServiceAccountName = obiName
	template.Spec.HostPID = true
	template.Spec.Tolerations = []corev1.Toleration{{Operator: corev1.TolerationOpExists}}
	template.Spec.Containers = []corev1.Container{{
		Name: obiName, Image: k.cfg.OBIImage,
		Args:            []string{"--config=" + configMountPath + "/" + configFile},
		SecurityContext: &corev1.SecurityContext{Privileged: new(true), RunAsUser: new(int64(0))},
		VolumeMounts:    []corev1.VolumeMount{{Name: "config", MountPath: configMountPath}},
	}}
	configMap := k.configMap(obiName, config)
	if k.cfg.ProfilerImage != "" {
		if err := k.addProfiler(&template.Spec, configMap); err != nil {
			return nil, err
		}
	}
	return []client.Object{
		&corev1.ServiceAccount{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceAccount"},
			ObjectMeta: k.namespacedMeta(obiName),
		},
		configMap,
		&appsv1.DaemonSet{
			TypeMeta:   metav1.TypeMeta{APIVersion: appsv1.SchemeGroupVersion.String(), Kind: "DaemonSet"},
			ObjectMeta: k.namespacedMeta(obiName),
			Spec: appsv1.DaemonSetSpec{
				Selector: &metav1.LabelSelector{MatchLabels: ownedLabels(obiName)}, Template: template,
			},
		},
	}, nil
}

// addProfiler runs the profiler in the OBI pod, as OBI's API listens only on the pod's loopback
// interface. They share a BPF map that tells the profiler which span a thread works on.
func (k *kubeCluster) addProfiler(pod *corev1.PodSpec, configMap *corev1.ConfigMap) error {
	config, err := yaml.Marshal(yamlMap{
		"receivers": yamlMap{"profiling": yamlMap{"obi_process_ctx": true, "probes": []string{"offcpu"}}},
		// One in ten waits is enough to find functions that are slow without using the CPU.
		"extensions": yamlMap{"offcpu": yamlMap{"threshold": 0.1}},
		"exporters":  yamlMap{"otlp_http": yamlMap{"endpoint": fmt.Sprintf("http://127.0.0.1:%d", obiAPIPort)}},
		"service": yamlMap{
			"extensions": []string{"offcpu"},
			"telemetry":  yamlMap{"metrics": yamlMap{"level": "none"}},
			"pipelines":  yamlMap{"profiles": yamlMap{"receivers": []string{"profiling"}, "exporters": []string{"otlp_http"}}},
		},
	})
	if err != nil {
		return err
	}
	configMap.Data[profilerConfigFile] = string(config)

	pod.Volumes = append(pod.Volumes, hostPathVolume(bpfVolume, bpfPath), hostPathVolume(tracingVolume, tracingPath))
	bpfMount := corev1.VolumeMount{Name: bpfVolume, MountPath: bpfPath}
	obi := &pod.Containers[0]
	obi.VolumeMounts = append(obi.VolumeMounts, bpfMount)
	pod.Containers = append(pod.Containers, corev1.Container{
		Name: profilerName, Image: k.cfg.ProfilerImage,
		Args:            []string{"--feature-gates=+service.profilesSupport", "--config=" + configMountPath + "/" + profilerConfigFile},
		SecurityContext: obi.SecurityContext.DeepCopy(),
		VolumeMounts: []corev1.VolumeMount{
			{Name: "config", MountPath: configMountPath},
			bpfMount,
			// The profiler looks up kernel tracepoints here.
			{Name: tracingVolume, MountPath: tracingPath, ReadOnly: true},
		},
	})
	return nil
}

func hostPathVolume(name, path string) corev1.Volume {
	return corev1.Volume{
		Name: name, VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: path}},
	}
}

func (k *kubeCluster) obiConfig(namespaces []string) (string, error) {
	endpoint := k.cfg.OTLPEndpoint
	if endpoint == "" {
		endpoint = fmt.Sprintf("http://%s.%s:%d", tempoName, k.cfg.Namespace, tempoOTLPPort)
	}
	instrument := make([]yamlMap, 0, len(namespaces))
	for _, namespace := range namespaces {
		instrument = append(instrument, yamlMap{"k8s_namespace": namespace})
	}
	config, err := yaml.Marshal(yamlMap{
		"otel_traces_export": yamlMap{"endpoint": endpoint, "protocol": "grpc"},
		"attributes":         yamlMap{"kubernetes": yamlMap{"enable": true}},
		"discovery":          yamlMap{"instrument": instrument},
		// The API has no authentication, so it must stay on the pod's loopback interface.
		"dynamic_instrumentation": yamlMap{
			"enabled": true, "listen_address": fmt.Sprintf("127.0.0.1:%d", obiAPIPort), "allow_actions": k.cfg.AllowActions,
			"interpreter_agents": k.cfg.InterpreterAgents,
		},
	})
	return string(config), err
}

func (k *kubeCluster) configMap(name, config string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: k.namespacedMeta(name),
		Data:       map[string]string{configFile: config},
	}
}

func podTemplate(name, config string) corev1.PodTemplateSpec {
	hash := sha256.Sum256([]byte(config))
	return corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{
			Labels: ownedLabels(name),
			// Restarts the pods when their configuration changes.
			Annotations: map[string]string{configHash: hex.EncodeToString(hash[:])},
		},
		Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
			Name: "config",
			VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: name},
			}},
		}}},
	}
}

// tempoObjects describe a single Tempo that keeps its traces only as long as its pod.
func (k *kubeCluster) tempoObjects() ([]client.Object, error) {
	encoded, err := yaml.Marshal(yamlMap{
		"server": yamlMap{"http_listen_port": tempoQueryPort},
		"distributor": yamlMap{"receivers": yamlMap{"otlp": yamlMap{"protocols": yamlMap{
			"grpc": yamlMap{"endpoint": fmt.Sprintf("0.0.0.0:%d", tempoOTLPPort)},
		}}}},
		"storage": yamlMap{"trace": yamlMap{
			"backend": "local",
			"wal":     yamlMap{"path": tempoDataPath + "/wal"},
			"local":   yamlMap{"path": tempoDataPath + "/blocks"},
		}},
	})
	if err != nil {
		return nil, err
	}
	config := string(encoded)
	template := podTemplate(tempoName, config)
	template.Spec.AutomountServiceAccountToken = new(false)
	template.Spec.SecurityContext = &corev1.PodSecurityContext{FSGroup: new(int64(10001))}
	template.Spec.Volumes = append(template.Spec.Volumes, corev1.Volume{
		Name: "data", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
	})
	template.Spec.Containers = []corev1.Container{{
		Name: tempoName, Image: tempoImage,
		Args: []string{"-config.file=" + configMountPath + "/" + configFile},
		ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{
			Path: "/ready", Port: intstr.FromInt32(tempoQueryPort),
		}}},
		VolumeMounts: []corev1.VolumeMount{
			{Name: "config", MountPath: configMountPath}, {Name: "data", MountPath: tempoDataPath},
		},
	}}
	return []client.Object{
		k.configMap(tempoName, config),
		&corev1.Service{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
			ObjectMeta: k.namespacedMeta(tempoName),
			Spec: corev1.ServiceSpec{
				Selector: ownedLabels(tempoName),
				Ports:    []corev1.ServicePort{{Name: "otlp-grpc", Port: tempoOTLPPort}},
			},
		},
		&appsv1.Deployment{
			TypeMeta:   metav1.TypeMeta{APIVersion: appsv1.SchemeGroupVersion.String(), Kind: "Deployment"},
			ObjectMeta: k.namespacedMeta(tempoName),
			Spec: appsv1.DeploymentSpec{
				Selector: &metav1.LabelSelector{MatchLabels: ownedLabels(tempoName)}, Template: template,
			},
		},
	}, nil
}

func (k *kubeCluster) install(ctx context.Context, namespaces []string) error {
	clusterScoped := k.clusterScopedObjects()
	if err := k.checkOwnership(ctx, clusterScoped); err != nil {
		return err
	}
	removing, _, err := k.removal(ctx)
	if err != nil {
		return err
	}
	if removing {
		return fmt.Errorf("the previous OBI in namespace %s is still being deleted; call installation_status with wait_for %s first", k.cfg.Namespace, waitForRemoved)
	}
	for _, namespace := range namespaces {
		if err := k.client.Get(ctx, client.ObjectKey{Name: namespace}, &corev1.Namespace{}); err != nil {
			return fmt.Errorf("namespace %s: %w", namespace, err)
		}
	}
	objects := clusterScoped
	if k.cfg.OTLPEndpoint == "" {
		tempo, err := k.tempoObjects()
		if err != nil {
			return err
		}
		objects = append(objects, tempo...)
	}
	obi, err := k.obiObjects(namespaces)
	if err != nil {
		return err
	}
	for _, object := range append(objects, obi...) {
		if err := k.client.Patch(ctx, object, client.Apply, client.FieldOwner(managedByValue), client.ForceOwnership); err != nil {
			return fmt.Errorf("applying %s: %w", describeObject(object), err)
		}
	}
	return nil
}

// checkOwnership prevents changing or deleting an object that install did not create.
func (k *kubeCluster) checkOwnership(ctx context.Context, objects []client.Object) error {
	for _, object := range objects {
		existing := object.DeepCopyObject().(client.Object)
		err := k.client.Get(ctx, client.ObjectKeyFromObject(object), existing)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("reading %s: %w", describeObject(object), err)
		}
		if existing.GetLabels()[managedByLabel] != managedByValue {
			return fmt.Errorf("%s exists and was not created by this server", describeObject(object))
		}
	}
	return nil
}

// uninstall deletes the namespace last, so that a partial failure can be retried.
func (k *kubeCluster) uninstall(ctx context.Context) error {
	objects := k.clusterScopedObjects()
	if err := k.checkOwnership(ctx, objects); err != nil {
		return err
	}
	var joined error
	for _, object := range slices.Backward(objects) {
		if err := k.client.Delete(ctx, object); client.IgnoreNotFound(err) != nil {
			joined = errors.Join(joined, fmt.Errorf("deleting %s: %w", describeObject(object), err))
		}
	}
	return joined
}

func describeObject(object client.Object) string {
	return object.GetObjectKind().GroupVersionKind().Kind + " " + object.GetName()
}
