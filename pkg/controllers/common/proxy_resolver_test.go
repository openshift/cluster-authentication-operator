package common

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corelistersv1 "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"

	operatorv1 "github.com/openshift/api/operator/v1"

	"github.com/openshift/cluster-authentication-operator/pkg/controllers/common/fakeinformer"
)

func TestAuthProxyResolver_NewTransport_Errors(t *testing.T) {
	emptyCMLister := corelistersv1.NewConfigMapLister(cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{}))

	t.Run("enabled callback error propagates", func(t *testing.T) {
		callbackErr := errors.New("not yet observed")
		resolver := NewAuthProxyResolver(
			func() (bool, error) { return false, callbackErr },
			&fakeinformer.Authentication{}, emptyCMLister,
		)
		_, err := resolver.NewTransport()
		require.ErrorIs(t, err, callbackErr)
	})

	t.Run("missing proxy CA configmap propagates", func(t *testing.T) {
		authCR := &operatorv1.Authentication{
			ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
			Spec: operatorv1.AuthenticationSpec{
				Proxy: operatorv1.AuthenticationProxyConfig{
					HTTPSProxy: "http://proxy:3128",
					TrustedCA:  operatorv1.AuthenticationConfigMapReference{Name: "missing-ca"},
				},
			},
		}
		resolver := NewAuthProxyResolver(
			enabledAuthProxy,
			&fakeinformer.Authentication{AuthLister: newOperatorAuthLister(authCR)},
			emptyCMLister,
		)
		_, err := resolver.NewTransport()
		require.ErrorContains(t, err, "missing-ca")
	})
}
