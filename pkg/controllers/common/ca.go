package common

import (
	"fmt"

	corelistersv1 "k8s.io/client-go/listers/core/v1"
)

// LoadCAData reads CA bundle bytes from a ConfigMap in openshift-config.
// It checks Data first and falls back to BinaryData for the given key.
func LoadCAData(cmLister corelistersv1.ConfigMapLister, caConfigMapName, key string) ([]byte, error) {
	cm, err := cmLister.ConfigMaps("openshift-config").Get(caConfigMapName)
	if err != nil {
		return nil, fmt.Errorf("unable to get configmap \"%s/%s\": %w", "openshift-config", caConfigMapName, err)
	}

	caData := []byte(cm.Data[key])
	if len(caData) == 0 {
		caData = cm.BinaryData[key]
	}
	if len(caData) == 0 {
		return nil, fmt.Errorf("configmap \"%s/%s\" has no CA data at key %q", "openshift-config", caConfigMapName, key)
	}
	return caData, nil
}
