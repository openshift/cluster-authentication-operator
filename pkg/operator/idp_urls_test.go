package operator

import (
	"errors"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	configv1 "github.com/openshift/api/config/v1"
)

func TestOAuthIDPEndpoints(t *testing.T) {
	oauth := &configv1.OAuth{}
	for _, config := range []configv1.IdentityProviderConfig{
		{Type: configv1.IdentityProviderTypeOpenID, OpenID: &configv1.OpenIDIdentityProvider{Issuer: "https://sso.example.com/"}},
		{Type: configv1.IdentityProviderTypeLDAP, LDAP: &configv1.LDAPIdentityProvider{URL: "ldap://ldap.example.com"}},
		{Type: configv1.IdentityProviderTypeGitHub, GitHub: &configv1.GitHubIdentityProvider{Hostname: "github.example.com"}},
		{Type: configv1.IdentityProviderTypeGitHub, GitHub: &configv1.GitHubIdentityProvider{}},
		{Type: configv1.IdentityProviderTypeGitLab, GitLab: &configv1.GitLabIdentityProvider{URL: "https://gitlab.example.com"}},
		{Type: configv1.IdentityProviderTypeHTPasswd, HTPasswd: &configv1.HTPasswdIdentityProvider{}},
		{Type: configv1.IdentityProviderTypeKeystone, Keystone: &configv1.KeystoneIdentityProvider{OAuthRemoteConnectionInfo: configv1.OAuthRemoteConnectionInfo{URL: "https://keystone.example.com"}}},
		{Type: configv1.IdentityProviderTypeBasicAuth, BasicAuth: &configv1.BasicAuthIdentityProvider{OAuthRemoteConnectionInfo: configv1.OAuthRemoteConnectionInfo{URL: "https://auth.example.com"}}},
		{Type: configv1.IdentityProviderTypeBasicAuth, BasicAuth: &configv1.BasicAuthIdentityProvider{OAuthRemoteConnectionInfo: configv1.OAuthRemoteConnectionInfo{URL: "https://%zz"}}},
		{Type: configv1.IdentityProviderTypeGoogle, Google: &configv1.GoogleIdentityProvider{}},
		{Type: configv1.IdentityProviderTypeRequestHeader, RequestHeader: &configv1.RequestHeaderIdentityProvider{}},
	} {
		oauth.Spec.IdentityProviders = append(oauth.Spec.IdentityProviders, configv1.IdentityProvider{IdentityProviderConfig: config})
	}
	lookupFailure := errors.New("OAuth lookup failed")
	for _, tt := range []struct {
		name                        string
		config                      *configv1.OAuth
		available                   bool
		modeErr, lookupErr, wantErr error
		want                        []string
	}{
		{name: "integrated OAuth", config: oauth, want: []string{
			"https://sso.example.com/.well-known/openid-configuration", "https://github.example.com", "https://github.com",
			"https://gitlab.example.com", "https://keystone.example.com", "https://auth.example.com", "https://accounts.google.com",
		}},
		{name: "OAuth deleted", lookupErr: apierrors.NewNotFound(configv1.Resource("oauths"), "cluster")},
		{name: "OAuth lookup error", lookupErr: lookupFailure, wantErr: lookupFailure},
		{name: "no providers", config: &configv1.OAuth{}},
		{name: "OIDC serving", config: oauth, available: true},
		{name: "availability error", modeErr: lookupFailure, wantErr: lookupFailure},
	} {
		t.Run(tt.name, func(t *testing.T) {
			probes := proxyConfigProbes{
				oidcAvailable: func() (bool, error) { return tt.available, tt.modeErr },
				getOAuth: func(name string) (*configv1.OAuth, error) {
					require.Equal(t, "cluster", name)
					require.False(t, tt.available)
					return tt.config, tt.lookupErr
				},
			}
			got, err := probes.oauthIDPEndpoints()
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, endpointStrings(got))
		})
	}
}

func endpointStrings(endpoints []*url.URL) []string {
	var result []string
	for _, endpoint := range endpoints {
		result = append(result, endpoint.String())
	}
	return result
}
