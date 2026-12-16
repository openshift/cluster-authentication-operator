package operator

import (
	"testing"

	configv1 "github.com/openshift/api/config/v1"
	"github.com/stretchr/testify/require"
)

func TestOIDCIssuerEndpoints(t *testing.T) {
	for _, tt := range []struct {
		name   string
		issuer configv1.TokenIssuer
		want   []string
	}{
		{name: "discovery path", issuer: configv1.TokenIssuer{URL: "https://issuer.example.com/"}, want: []string{"https://issuer.example.com/.well-known/openid-configuration"}},
		{name: "discovery override", issuer: configv1.TokenIssuer{URL: "https://issuer.example.com", DiscoveryURL: "https://discovery.example.net/custom"}, want: []string{"https://discovery.example.net/custom"}},
		{name: "no URL"},
		{name: "invalid URL", issuer: configv1.TokenIssuer{URL: "https://%zz"}},
		{name: "relative URL", issuer: configv1.TokenIssuer{URL: "/relative"}},
		{name: "unsupported scheme", issuer: configv1.TokenIssuer{URL: "ftp://issuer.example.com"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			probes := proxyConfigProbes{oidcProviders: func() ([]configv1.OIDCProvider, error) {
				return []configv1.OIDCProvider{{Issuer: tt.issuer}}, nil
			}}
			urls, err := probes.oidcIssuerEndpoints()
			require.NoError(t, err)
			require.Equal(t, tt.want, endpointStrings(urls))
		})
	}
}
