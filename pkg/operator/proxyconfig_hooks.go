package operator

import (
	"crypto/x509"
	"net/url"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/tools/cache"
	"k8s.io/klog/v2"

	configv1 "github.com/openshift/api/config/v1"
	"github.com/openshift/api/features"
	routev1 "github.com/openshift/api/route/v1"
	"github.com/openshift/cluster-authentication-operator/pkg/controllers/common"
	"github.com/openshift/cluster-authentication-operator/pkg/controllers/customroute"
	"github.com/openshift/library-go/pkg/operator/configobserver/featuregates"
	"github.com/openshift/library-go/pkg/operator/proxyconfig"
	"github.com/openshift/library-go/pkg/route/routeapihelpers"
)

type proxyConfigProbes struct {
	proxyResolver proxyconfig.ProxyResolver
	oidcAvailable func() (bool, error)
	oidcProviders func() ([]configv1.OIDCProvider, error)

	getRoute        func(name string) (*routev1.Route, error)
	getOAuth        func(name string) (*configv1.OAuth, error)
	resolveIssuerCA func(name string) (string, error)
}

// ResolveProxy returns the proxy used by the active probes. Once OIDC is serving,
// the OAuth route is gone and only a webhook using the proxy needs validation.
func (p *proxyConfigProbes) ResolveProxy() (proxyconfig.ResolvedProxy, error) {
	proxy, err := p.proxyResolver.ResolveProxy()
	if err != nil || !proxy.IsProxyConfigured() {
		return proxy, err
	}
	if available, err := p.oidcAvailable(); err != nil || !available {
		return proxy, err
	}
	endpoints, err := p.oidcIssuerEndpoints()
	if err != nil || len(endpoints) == 0 {
		return proxyconfig.ResolvedProxy{}, err
	}
	return proxy, nil
}

// probedOIDCProviders selects issuers when the oauth-apiserver webhook uses the component proxy.
func probedOIDCProviders(getAuth func() (*configv1.Authentication, error), currentGates func() (featuregates.FeatureGate, error)) func() ([]configv1.OIDCProvider, error) {
	return func() ([]configv1.OIDCProvider, error) {
		auth, err := getAuth()
		if err != nil || auth.Spec.Type != configv1.AuthenticationTypeOIDC {
			return nil, err
		}
		gates, err := currentGates()
		if err != nil {
			return nil, err
		}
		if !gates.Enabled(features.FeatureGateAuthenticationComponentProxyExternalOIDC) || !common.ExternalOIDCWebhookArchitectureRequired(gates) {
			return nil, nil
		}
		return auth.Spec.OIDCProviders, nil
	}
}

func (p *proxyConfigProbes) oidcIssuerEndpoints() ([]*url.URL, error) {
	providers, err := p.oidcProviders()
	if err != nil {
		return nil, err
	}
	return parseEndpointURLs(oidcIssuerDiscoveryURLs(providers)), nil
}

func (p *proxyConfigProbes) oauthRouteHealthzEndpoints() ([]*url.URL, error) {
	if available, err := p.oidcAvailable(); err != nil || available {
		return nil, err
	}
	route, err := p.getRoute(customroute.OAuthComponentRouteName)
	if err != nil {
		return nil, err
	}
	routeURL, _, err := routeapihelpers.IngressURI(route, "")
	if err != nil {
		return nil, err
	}
	routeURL.Path = "/healthz"
	return []*url.URL{routeURL}, nil
}

func (p *proxyConfigProbes) oauthIDPEndpoints() ([]*url.URL, error) {
	if available, err := p.oidcAvailable(); err != nil || available {
		return nil, err
	}
	oauth, err := p.getOAuth("cluster")
	if apierrors.IsNotFound(err) {
		// An empty list clears the warning group's last successful validation.
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseEndpointURLs(extractIdPURLs(oauth)), nil
}

// The external OIDC controller reports unusable issuer CAs. Skip them here so that
// one malformed bundle cannot prevent the other proxy checks from running.
func (p *proxyConfigProbes) oidcIssuerCABundles() ([][]byte, error) {
	providers, err := p.oidcProviders()
	if err != nil {
		return nil, err
	}
	var bundles [][]byte
	for _, name := range oidcIssuerCAConfigMapNames(providers) {
		ca, err := p.resolveIssuerCA(name)
		if err != nil {
			klog.Warningf("skipping OIDC issuer CA configmap %q for the proxy check: %v", name, err)
			continue
		}
		data := []byte(ca)
		if !x509.NewCertPool().AppendCertsFromPEM(data) {
			klog.Warningf("skipping OIDC issuer CA configmap %q for the proxy check: no valid PEM certificates in ca-bundle.crt", name)
			continue
		}
		bundles = append(bundles, data)
	}
	return bundles, nil
}

// configMapFilter accepts changes to the proxy and issuer CAs. Enqueue on lookup
// errors so the controller can retry and report its status.
func (p *proxyConfigProbes) configMapFilter(obj any) bool {
	name, err := cache.DeletionHandlingObjectToName(obj)
	if err != nil || name.Name == "" {
		return true
	}
	proxy, err := p.proxyResolver.ResolveProxy()
	if err != nil || proxy.TrustedCA.Name == name.Name {
		return true
	}
	providers, err := p.oidcProviders()
	return err != nil || slices.Contains(oidcIssuerCAConfigMapNames(providers), name.Name)
}
