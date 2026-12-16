package operator

import (
	"crypto/x509"
	"net/url"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/klog/v2"

	configv1 "github.com/openshift/api/config/v1"
	routev1 "github.com/openshift/api/route/v1"
	"github.com/openshift/library-go/pkg/route/routeapihelpers"
)

// oidcIssuersProber returns a function reporting the Authentication config and whether the external OIDC issuers
// are to be probed by the proxy controller. That is the case only when the oauth-apiserver talks to the issuers
// through the proxy: OIDC is configured, the external OIDC proxy gate is enabled (otherwise the workload does not
// use spec.proxy, so probing with it would be misleading) and the webhook architecture is in use.
func oidcIssuersProber(
	getAuth func() (*configv1.Authentication, error),
	proxyEnabled func() (bool, error),
	webhookArchitectureRequired func() (bool, error),
) func() (*configv1.Authentication, bool, error) {
	return func() (*configv1.Authentication, bool, error) {
		auth, err := getAuth()
		if err != nil {
			return nil, false, err
		}
		if auth.Spec.Type != configv1.AuthenticationTypeOIDC {
			return nil, false, nil
		}
		if enabled, err := proxyEnabled(); err != nil || !enabled {
			return nil, false, err
		}
		webhookArchitecture, err := webhookArchitectureRequired()
		return auth, webhookArchitecture, err
	}
}

// oauthRouteHealthzEndpoints returns the endpoint function checking the oauth route's /healthz.
// It yields no endpoints once OIDC is serving, as the route is gone then.
func oauthRouteHealthzEndpoints(
	oidcAvailable func() (bool, error),
	getRoute func() (*routev1.Route, error),
) func() ([]*url.URL, error) {
	return func() ([]*url.URL, error) {
		if available, err := oidcAvailable(); err != nil || available {
			return nil, err
		}
		route, err := getRoute()
		if err != nil {
			return nil, err
		}
		routeURL, _, err := routeapihelpers.IngressURI(route, "")
		if err != nil {
			return nil, err
		}
		routeURL.Path = "healthz"
		return []*url.URL{routeURL}, nil
	}
}

// oidcIssuerCABundles returns the CA bundles of the probed external OIDC issuers. Unusable ones are skipped
// with a warning, as the external OIDC controller reports them already and an unparsable bundle would fail
// the creation of the probe clients, and thus all the proxy checks.
func oidcIssuerCABundles(
	probed func() (*configv1.Authentication, bool, error),
	getConfigMap func(name string) (*corev1.ConfigMap, error),
) func() ([][]byte, error) {
	return func() ([][]byte, error) {
		auth, ok, err := probed()
		if err != nil || !ok {
			return nil, err
		}
		var bundles [][]byte
		for _, name := range oidcIssuerCAConfigMapNames(auth) {
			cm, err := getConfigMap(name)
			if err != nil {
				klog.Warningf("skipping OIDC issuer CA configmap %q for the proxy check: %v", name, err)
				continue
			}
			data := cm.Data["ca-bundle.crt"]
			if len(data) == 0 {
				continue
			}
			if !x509.NewCertPool().AppendCertsFromPEM([]byte(data)) {
				klog.Warningf("skipping OIDC issuer CA configmap %q for the proxy check: no valid PEM certificates in ca-bundle.crt", name)
				continue
			}
			bundles = append(bundles, []byte(data))
		}
		return bundles, nil
	}
}

// proxyConfigMapFilter returns the informer event filter that lets only the ConfigMaps read by the proxy
// controller trigger a sync: the proxy trusted CA and the probed OIDC issuer CAs.
// When in doubt (unknown object, errors), the event is let through.
func proxyConfigMapFilter(
	trustedCAName func() (string, error),
	probed func() (*configv1.Authentication, bool, error),
) func(obj interface{}) bool {
	return func(obj interface{}) bool {
		name, ok := objectName(obj)
		if !ok {
			return true
		}
		if caName, err := trustedCAName(); err != nil || caName == name {
			return true
		}
		auth, ok, err := probed()
		if err != nil {
			return true
		}
		return ok && slices.Contains(oidcIssuerCAConfigMapNames(auth), name)
	}
}
