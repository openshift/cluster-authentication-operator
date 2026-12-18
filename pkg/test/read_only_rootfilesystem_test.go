package test

import (
	"os"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/ghodss/yaml"
	"github.com/openshift/cluster-authentication-operator/bindata"
)

func TestAuthenticationDeploymentsUseReadOnlyRootFilesystem(t *testing.T) {
	operatorManifest, err := os.ReadFile("../../manifests/07_deployment.yaml")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name          string
		manifest      []byte
		mainContainer string
		needsTmp      bool
		initCAVolume  string
		initCAMount   string
		resetCABundle bool
		injectedCA    string
	}{
		{
			name:          "authentication operator",
			manifest:      operatorManifest,
			mainContainer: "authentication-operator",
			needsTmp:      true,
			initCAVolume:  "ca-trust-pem-base",
			initCAMount:   "/var/run/ca-trust/pem-base",
			resetCABundle: true,
			injectedCA:    "cp -f /var/run/configmaps/trusted-ca-bundle/ca-bundle.crt",
		},
		{
			name:          "oauth openshift",
			manifest:      bindata.MustAsset("oauth-openshift/deployment.yaml"),
			mainContainer: "oauth-openshift",
			initCAVolume:  "ca-trust-pem",
			initCAMount:   "/var/run/ca-trust/pem",
		},
		{
			name:          "oauth apiserver",
			manifest:      bindata.MustAsset("oauth-apiserver/deploy.yaml"),
			mainContainer: "oauth-apiserver",
			initCAVolume:  "ca-trust-pem",
			initCAMount:   "/var/run/ca-trust/pem",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var deployment appsv1.Deployment
			if err := yaml.Unmarshal(tt.manifest, &deployment); err != nil {
				t.Fatalf("failed to decode deployment: %v", err)
			}

			podSpec := deployment.Spec.Template.Spec
			if len(podSpec.Containers) == 0 {
				t.Fatal("deployment has no containers")
			}
			for _, container := range append(podSpec.InitContainers, podSpec.Containers...) {
				assertReadOnlyRootFilesystem(t, container)
			}

			assertEmptyDirVolume(t, podSpec.Volumes, "ca-trust-pem")
			assertEmptyDirVolume(t, podSpec.Volumes, tt.initCAVolume)

			assertVolumeMount(t, podSpec.InitContainers, "prepare-ca-trust-bundle", tt.initCAVolume, tt.initCAMount)
			assertVolumeMount(t, podSpec.Containers, tt.mainContainer, "ca-trust-pem", "/etc/pki/ca-trust/extracted/pem")
			if tt.resetCABundle {
				assertReadOnlyVolumeMount(t, podSpec.Containers, tt.mainContainer, tt.initCAVolume, tt.initCAMount)
				assertCABundleResetBeforeInjection(t, podSpec.Containers, tt.mainContainer, tt.injectedCA)
				assertTerminationMarkerClearedBeforeStart(t, podSpec.Containers, tt.mainContainer)
			}
			if tt.needsTmp {
				assertEmptyDirVolume(t, podSpec.Volumes, "tmp")
				assertVolumeMount(t, podSpec.Containers, tt.mainContainer, "tmp", "/tmp")
			}
		})
	}
}

func assertEmptyDirVolume(t *testing.T, volumes []corev1.Volume, volumeName string) {
	t.Helper()
	for _, volume := range volumes {
		if volume.Name == volumeName && volume.EmptyDir != nil {
			return
		}
	}
	t.Fatalf("deployment has no writable %q volume", volumeName)
}

func assertReadOnlyRootFilesystem(t *testing.T, container corev1.Container) {
	t.Helper()
	if container.SecurityContext == nil || container.SecurityContext.ReadOnlyRootFilesystem == nil || !*container.SecurityContext.ReadOnlyRootFilesystem {
		t.Errorf("container %q does not have readOnlyRootFilesystem enabled", container.Name)
	}
}

func assertReadOnlyVolumeMount(t *testing.T, containers []corev1.Container, containerName, volumeName, mountPath string) {
	t.Helper()
	container := findContainer(t, containers, containerName)
	for _, mount := range container.VolumeMounts {
		if mount.Name == volumeName && mount.MountPath == mountPath {
			if !mount.ReadOnly {
				t.Fatalf("container %q does not mount volume %q read-only", containerName, volumeName)
			}
			return
		}
	}
	t.Fatalf("container %q does not mount volume %q at %q", containerName, volumeName, mountPath)
}

func assertCABundleResetBeforeInjection(t *testing.T, containers []corev1.Container, containerName, injectedCACommand string) {
	t.Helper()
	container := findContainer(t, containers, containerName)
	command := strings.Join(container.Args, "\n")
	resetCommand := "cp -a /var/run/ca-trust/pem-base/. /etc/pki/ca-trust/extracted/pem/"
	resetIndex := strings.Index(command, resetCommand)
	injectionIndex := strings.Index(command, injectedCACommand)
	if resetIndex == -1 || injectionIndex == -1 || resetIndex > injectionIndex {
		t.Fatalf("container %q must restore the image CA bundle before applying the injected bundle", containerName)
	}
}

func assertTerminationMarkerClearedBeforeStart(t *testing.T, containers []corev1.Container, containerName string) {
	t.Helper()
	container := findContainer(t, containers, containerName)
	command := strings.Join(container.Args, "\n")
	clearIndex := strings.Index(command, "rm -f /tmp/terminate")
	startIndex := strings.Index(command, "exec authentication-operator")
	if clearIndex == -1 || startIndex == -1 || clearIndex > startIndex {
		t.Fatalf("container %q must remove the previous termination marker before starting", containerName)
	}
}

func assertVolumeMount(t *testing.T, containers []corev1.Container, containerName, volumeName, mountPath string) {
	t.Helper()
	container := findContainer(t, containers, containerName)
	for _, mount := range container.VolumeMounts {
		if mount.Name == volumeName && mount.MountPath == mountPath {
			return
		}
	}
	t.Fatalf("container %q does not mount volume %q at %q", containerName, volumeName, mountPath)
}

func findContainer(t *testing.T, containers []corev1.Container, name string) corev1.Container {
	t.Helper()
	for _, container := range containers {
		if container.Name == name {
			return container
		}
	}
	t.Fatalf("container %q was not found", name)
	return corev1.Container{}
}
