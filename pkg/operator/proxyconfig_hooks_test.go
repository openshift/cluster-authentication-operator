package operator

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/tools/cache"

	configv1 "github.com/openshift/api/config/v1"
	"github.com/openshift/api/features"
	routev1 "github.com/openshift/api/route/v1"
	"github.com/openshift/cluster-authentication-operator/pkg/internal/transporttest"
	"github.com/openshift/library-go/pkg/operator/configobserver/featuregates"
	"github.com/openshift/library-go/pkg/operator/proxyconfig"
	proxyfake "github.com/openshift/library-go/pkg/operator/proxyconfig/fake"
)

func TestProbedOIDCProviders(t *testing.T) {
	proxyGate := features.FeatureGateAuthenticationComponentProxyExternalOIDC
	webhookGate := features.FeatureGateExternalOIDCAsWebhook
	claimsGate := features.FeatureGateExternalOIDCExternalClaimsSourcing
	known := sets.New(proxyGate, webhookGate, claimsGate)
	oidc := &configv1.Authentication{Spec: configv1.AuthenticationSpec{
		Type: configv1.AuthenticationTypeOIDC, OIDCProviders: []configv1.OIDCProvider{{Name: "issuer"}},
	}}
	failure := errors.New("not synced")
	for _, tt := range []struct {
		name              string
		auth              *configv1.Authentication
		authErr, gatesErr error
		enabled           []configv1.FeatureGateName
		want              []configv1.OIDCProvider
		wantErr           error
	}{
		{name: "auth error", authErr: failure, wantErr: failure},
		{name: "integrated OAuth skips gates", auth: &configv1.Authentication{}, gatesErr: failure},
		{name: "gate error", auth: oidc, gatesErr: failure, wantErr: failure},
		{name: "proxy gate disabled", auth: oidc, enabled: []configv1.FeatureGateName{webhookGate}},
		{name: "direct OIDC", auth: oidc, enabled: []configv1.FeatureGateName{proxyGate}},
		{name: "webhook", auth: oidc, enabled: []configv1.FeatureGateName{proxyGate, webhookGate}, want: oidc.Spec.OIDCProviders},
		{name: "external claims", auth: oidc, enabled: []configv1.FeatureGateName{proxyGate, claimsGate}, want: oidc.Spec.OIDCProviders},
	} {
		t.Run(tt.name, func(t *testing.T) {
			gates := featuregates.NewFeatureGate(tt.enabled, sets.List(known.Difference(sets.New(tt.enabled...))))
			got, err := probedOIDCProviders(
				func() (*configv1.Authentication, error) { return tt.auth, tt.authErr },
				func() (featuregates.FeatureGate, error) { return gates, tt.gatesErr },
			)()
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestResolveProxyForProbes(t *testing.T) {
	proxy := proxyconfig.ResolvedProxy{HTTPSProxy: "https://proxy.example.org", TrustedCA: types.NamespacedName{Namespace: "openshift-config", Name: "proxy-ca"}}
	failure := errors.New("not synced")
	for _, tt := range []struct {
		name                          string
		proxy                         proxyconfig.ResolvedProxy
		available                     bool
		issuer                        string
		availabilityErr, providersErr error
		want                          proxyconfig.ResolvedProxy
		wantErr                       error
	}{
		{name: "no proxy skips mode lookup", availabilityErr: failure},
		{name: "mode lookup failed", proxy: proxy, availabilityErr: failure, wantErr: failure},
		{name: "OAuth still serving", proxy: proxy, providersErr: failure, want: proxy},
		{name: "serving OIDC without issuer probes", proxy: proxy, available: true},
		{name: "issuer lookup failed", proxy: proxy, available: true, providersErr: failure, wantErr: failure},
		{name: "serving OIDC with issuer probes", proxy: proxy, available: true, issuer: "https://issuer.example.org", want: proxy},
	} {
		t.Run(tt.name, func(t *testing.T) {
			probes := proxyConfigProbes{
				proxyResolver: &proxyfake.ProxyResolver{Proxy: tt.proxy},
				oidcAvailable: func() (bool, error) { return tt.available, tt.availabilityErr },
				oidcProviders: func() ([]configv1.OIDCProvider, error) {
					return []configv1.OIDCProvider{{Issuer: configv1.TokenIssuer{URL: tt.issuer}}}, tt.providersErr
				},
			}
			got, err := probes.ResolveProxy()
			require.ErrorIs(t, err, tt.wantErr)
			if err == nil {
				require.Equal(t, tt.want, got)
			}
		})
	}
}

func TestOAuthRouteHealthzEndpoints(t *testing.T) {
	route := &routev1.Route{
		ObjectMeta: metav1.ObjectMeta{Namespace: "openshift-authentication", Name: "oauth-openshift"},
		Spec:       routev1.RouteSpec{TLS: &routev1.TLSConfig{}},
	}
	admitted := route.DeepCopy()
	admitted.Status.Ingress = []routev1.RouteIngress{{
		Host: "oauth.example.com", Conditions: []routev1.RouteIngressCondition{{Type: routev1.RouteAdmitted, Status: corev1.ConditionTrue}},
	}}
	for _, tt := range []struct {
		name      string
		available bool
		modeErr   error
		route     *routev1.Route
		want      []string
		wantErr   bool
	}{
		{name: "OIDC serving skips route", available: true},
		{name: "mode error", modeErr: errors.New("not synced"), wantErr: true},
		{name: "missing route", wantErr: true},
		{name: "unadmitted route", route: route, wantErr: true},
		{name: "admitted route", route: admitted, want: []string{"https://oauth.example.com/healthz"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			probes := proxyConfigProbes{
				oidcAvailable: func() (bool, error) { return tt.available, tt.modeErr },
				getRoute: func(name string) (*routev1.Route, error) {
					require.Equal(t, "oauth-openshift", name)
					require.False(t, tt.available)
					require.NoError(t, tt.modeErr)
					if tt.route == nil {
						return nil, errors.New("missing route")
					}
					return tt.route, nil
				},
			}
			got, err := probes.oauthRouteHealthzEndpoints()
			require.Equal(t, tt.wantErr, err != nil)
			require.Equal(t, tt.want, endpointStrings(got))
		})
	}
}

func issuerCAs(names ...string) []configv1.OIDCProvider {
	var providers []configv1.OIDCProvider
	for _, name := range names {
		providers = append(providers, configv1.OIDCProvider{Issuer: configv1.TokenIssuer{CertificateAuthority: configv1.ConfigMapNameReference{Name: name}}})
	}
	return providers
}

func TestOIDCIssuerCABundles(t *testing.T) {
	_, pem := transporttest.MakeSelfSignedCA(t)
	data := map[string]string{"good": string(pem), "junk": "invalid PEM"}
	resolveIssuerCA := func(name string) (string, error) {
		value, ok := data[name]
		if !ok {
			return "", errors.New("missing configmap")
		}
		return value, nil
	}
	for _, tt := range []struct {
		name      string
		providers []configv1.OIDCProvider
		err       error
		want      [][]byte
	}{
		{name: "issuer lookup failed", err: errors.New("not synced")},
		{name: "issuer probes disabled"},
		{name: "skip unusable CAs and deduplicate valid bundles", providers: issuerCAs("", "missing", "junk", "good", "good"), want: [][]byte{pem}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			probes := proxyConfigProbes{
				oidcProviders:   func() ([]configv1.OIDCProvider, error) { return tt.providers, tt.err },
				resolveIssuerCA: resolveIssuerCA,
			}
			got, err := probes.oidcIssuerCABundles()
			require.ErrorIs(t, err, tt.err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestProxyConfigMapFilter(t *testing.T) {
	cm := func(name string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name}}
	}
	failure := errors.New("not synced")
	for _, tt := range []struct {
		name                   string
		obj                    any
		providers              []configv1.OIDCProvider
		proxyErr, providersErr error
		want                   bool
	}{
		{name: "unknown object", obj: "not an object", want: true},
		{name: "proxy CA", obj: cm("proxy-ca"), want: true},
		{name: "proxy lookup failed", obj: cm("other"), proxyErr: failure, want: true},
		{name: "issuer lookup failed", obj: cm("other"), providersErr: failure, want: true},
		{name: "issuer CA while probing", obj: cm("issuer-ca"), providers: issuerCAs("issuer-ca"), want: true},
		{name: "issuer CA while disabled", obj: cm("issuer-ca")},
		{name: "unrelated while probing", obj: cm("other"), providers: issuerCAs("issuer-ca")},
		{name: "deleted proxy CA", obj: cache.DeletedFinalStateUnknown{Key: "openshift-config/proxy-ca"}, want: true},
		{name: "unrelated deletion", obj: cache.DeletedFinalStateUnknown{Key: "openshift-config/other"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			probes := proxyConfigProbes{
				proxyResolver: &proxyfake.ProxyResolver{Proxy: proxyconfig.ResolvedProxy{TrustedCA: types.NamespacedName{Namespace: "openshift-config", Name: "proxy-ca"}}, Err: tt.proxyErr},
				oidcProviders: func() ([]configv1.OIDCProvider, error) { return tt.providers, tt.providersErr },
			}
			require.Equal(t, tt.want, probes.configMapFilter(tt.obj))
		})
	}
}
