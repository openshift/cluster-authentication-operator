package operator

import (
	"errors"
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	configv1 "github.com/openshift/api/config/v1"
	routev1 "github.com/openshift/api/route/v1"
)

func boolFn(v bool, err error) func() (bool, error) {
	return func() (bool, error) { return v, err }
}

func oidcAuth(caNames ...string) *configv1.Authentication {
	auth := &configv1.Authentication{Spec: configv1.AuthenticationSpec{Type: configv1.AuthenticationTypeOIDC}}
	for _, name := range caNames {
		p := configv1.OIDCProvider{}
		p.Issuer.CertificateAuthority.Name = name
		auth.Spec.OIDCProviders = append(auth.Spec.OIDCProviders, p)
	}
	return auth
}

func TestOIDCIssuersProber(t *testing.T) {
	boom := errors.New("boom")
	integrated := &configv1.Authentication{Spec: configv1.AuthenticationSpec{Type: configv1.AuthenticationTypeIntegratedOAuth}}
	oidc := oidcAuth()

	tests := []struct {
		name        string
		auth        *configv1.Authentication
		authErr     error
		proxy, hook func() (bool, error)
		wantAuth    bool
		wantProbed  bool
		wantErr     bool
	}{
		{name: "auth error", authErr: boom, proxy: boolFn(true, nil), hook: boolFn(true, nil), wantErr: true},
		{name: "integrated oauth", auth: integrated, proxy: boolFn(true, nil), hook: boolFn(true, nil)},
		{name: "gate disabled", auth: oidc, proxy: boolFn(false, nil), hook: boolFn(true, nil)},
		{name: "gate error", auth: oidc, proxy: boolFn(false, boom), hook: boolFn(true, nil), wantErr: true},
		{name: "webhook architecture not required", auth: oidc, proxy: boolFn(true, nil), hook: boolFn(false, nil), wantAuth: true},
		{name: "webhook architecture error", auth: oidc, proxy: boolFn(true, nil), hook: boolFn(false, boom), wantAuth: true, wantErr: true},
		{name: "probed", auth: oidc, proxy: boolFn(true, nil), hook: boolFn(true, nil), wantAuth: true, wantProbed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, probed, err := oidcIssuersProber(
				func() (*configv1.Authentication, error) { return tt.auth, tt.authErr },
				tt.proxy, tt.hook,
			)()
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if probed != tt.wantProbed {
				t.Errorf("probed = %v, want %v", probed, tt.wantProbed)
			}
			if (auth != nil) != tt.wantAuth {
				t.Errorf("auth returned = %v, want %v", auth != nil, tt.wantAuth)
			}
		})
	}
}

func TestOAuthRouteHealthzEndpoints(t *testing.T) {
	boom := errors.New("boom")
	route := func(admitted corev1.ConditionStatus, tls bool) *routev1.Route {
		r := &routev1.Route{Status: routev1.RouteStatus{Ingress: []routev1.RouteIngress{{
			Host:       "oauth.example.com",
			Conditions: []routev1.RouteIngressCondition{{Type: routev1.RouteAdmitted, Status: admitted}},
		}}}}
		if tls {
			r.Spec.TLS = &routev1.TLSConfig{}
		}
		return r
	}

	tests := []struct {
		name      string
		oidc      func() (bool, error)
		route     *routev1.Route
		routeErr  error
		want      []string
		wantErr   bool
		wantFetch bool
	}{
		{name: "oidc available skips the route", oidc: boolFn(true, nil)},
		{name: "oidc check error", oidc: boolFn(false, boom), wantErr: true},
		{name: "route error", oidc: boolFn(false, nil), routeErr: boom, wantErr: true, wantFetch: true},
		{name: "route not admitted", oidc: boolFn(false, nil), route: route(corev1.ConditionFalse, true), wantErr: true, wantFetch: true},
		{name: "healthz url", oidc: boolFn(false, nil), route: route(corev1.ConditionTrue, true), want: []string{"https://oauth.example.com/healthz"}, wantFetch: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fetched := false
			got, err := oauthRouteHealthzEndpoints(tt.oidc, func() (*routev1.Route, error) {
				fetched = true
				return tt.route, tt.routeErr
			})()
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if fetched != tt.wantFetch {
				t.Errorf("route fetched = %v, want %v", fetched, tt.wantFetch)
			}
			var gotStr []string
			for _, u := range got {
				gotStr = append(gotStr, u.String())
			}
			if !reflect.DeepEqual(gotStr, tt.want) {
				t.Errorf("endpoints = %v, want %v", gotStr, tt.want)
			}
		})
	}
}

func TestOIDCIssuerCABundles(t *testing.T) {
	boom := errors.New("boom")
	validPEM := func() string {
		// self-signed throwaway certificate, only used for PEM parsing
		return `-----BEGIN CERTIFICATE-----
MIIBhTCCASugAwIBAgIQIRi6zePL6mKjOipn+dNuaTAKBggqhkjOPQQDAjASMRAw
DgYDVQQKEwdBY21lIENvMB4XDTE3MTAyMDE5NDMwNloXDTE4MTAyMDE5NDMwNlow
EjEQMA4GA1UEChMHQWNtZSBDbzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABD0d
7VNhbWvZLWPuj/RtHFjvtJBEwOkhbN/BnnE8rnZR8+sbwnc/KhCk3FhnpHZnQz7B
5aETbbIgmuvewdjvSBSjYzBhMA4GA1UdDwEB/wQEAwICpDATBgNVHSUEDDAKBggr
BgEFBQcDATAPBgNVHRMBAf8EBTADAQH/MCkGA1UdEQQiMCCCDmxvY2FsaG9zdDo1
NDUzgg4xMjcuMC4wLjE6NTQ1MzAKBggqhkjOPQQDAgNIADBFAiEA2zpJEPQyz6/l
Wf86aX6PepsntZv2GYlA5UpabfT2EZICICpJ5h/iI+i341gBmLiAFQOyTDT+/wQc
6MF9+Yw1Yy0t
-----END CERTIFICATE-----`
	}()
	cms := map[string]*corev1.ConfigMap{
		"good":  {Data: map[string]string{"ca-bundle.crt": validPEM}},
		"empty": {Data: map[string]string{}},
		"junk":  {Data: map[string]string{"ca-bundle.crt": "not a pem"}},
	}
	get := func(name string) (*corev1.ConfigMap, error) {
		if cm, ok := cms[name]; ok {
			return cm, nil
		}
		return nil, apierrors.NewNotFound(corev1.Resource("configmaps"), name)
	}
	probed := func(auth *configv1.Authentication, ok bool, err error) func() (*configv1.Authentication, bool, error) {
		return func() (*configv1.Authentication, bool, error) { return auth, ok, err }
	}

	tests := []struct {
		name    string
		probed  func() (*configv1.Authentication, bool, error)
		want    int
		wantErr bool
	}{
		{name: "probe error", probed: probed(nil, false, boom), wantErr: true},
		{name: "not probed", probed: probed(oidcAuth("good"), false, nil)},
		{name: "valid bundle", probed: probed(oidcAuth("good"), true, nil), want: 1},
		{name: "duplicates counted once", probed: probed(oidcAuth("good", "good"), true, nil), want: 1},
		{name: "missing, empty and unparsable are skipped", probed: probed(oidcAuth("missing", "empty", "junk", "good"), true, nil), want: 1},
		{name: "no CA configured", probed: probed(oidcAuth(""), true, nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := oidcIssuerCABundles(tt.probed, get)()
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if len(got) != tt.want {
				t.Errorf("got %d bundles, want %d", len(got), tt.want)
			}
		})
	}
}

func TestProxyConfigMapFilter(t *testing.T) {
	boom := errors.New("boom")
	cm := func(name string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name}}
	}
	caName := func(name string, err error) func() (string, error) {
		return func() (string, error) { return name, err }
	}
	probed := func(auth *configv1.Authentication, ok bool, err error) func() (*configv1.Authentication, bool, error) {
		return func() (*configv1.Authentication, bool, error) { return auth, ok, err }
	}

	tests := []struct {
		name   string
		obj    interface{}
		ca     func() (string, error)
		probed func() (*configv1.Authentication, bool, error)
		want   bool
	}{
		{name: "object without name", obj: "not an object", ca: caName("proxy-ca", nil), probed: probed(nil, false, nil), want: true},
		{name: "proxy CA", obj: cm("proxy-ca"), ca: caName("proxy-ca", nil), probed: probed(nil, false, nil), want: true},
		{name: "proxy resolution error", obj: cm("other"), ca: caName("", boom), probed: probed(nil, false, nil), want: true},
		{name: "probe error", obj: cm("other"), ca: caName("proxy-ca", nil), probed: probed(nil, false, boom), want: true},
		{name: "unrelated, not probing", obj: cm("other"), ca: caName("proxy-ca", nil), probed: probed(oidcAuth("issuer-ca"), false, nil), want: false},
		{name: "issuer CA while probing", obj: cm("issuer-ca"), ca: caName("proxy-ca", nil), probed: probed(oidcAuth("issuer-ca"), true, nil), want: true},
		{name: "issuer CA while not probing", obj: cm("issuer-ca"), ca: caName("proxy-ca", nil), probed: probed(oidcAuth("issuer-ca"), false, nil), want: false},
		{name: "unrelated while probing", obj: cm("other"), ca: caName("proxy-ca", nil), probed: probed(oidcAuth("issuer-ca"), true, nil), want: false},
		{name: "tombstone", obj: cache.DeletedFinalStateUnknown{Obj: cm("proxy-ca")}, ca: caName("proxy-ca", nil), probed: probed(nil, false, nil), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := proxyConfigMapFilter(tt.ca, tt.probed)(tt.obj); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
