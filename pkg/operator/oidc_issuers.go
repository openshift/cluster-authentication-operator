package operator

import (
	"net/url"
	"slices"
	"strings"

	"k8s.io/klog/v2"

	configv1 "github.com/openshift/api/config/v1"
)

// parseEndpointURLs parses the endpoint URLs for the proxy config checks, skipping the invalid ones.
func parseEndpointURLs(rawURLs []string) []*url.URL {
	urls := make([]*url.URL, 0, len(rawURLs))
	for i, raw := range rawURLs {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			// The URL and parse error can contain credentials.
			klog.Warningf("skipping invalid proxy check endpoint at index %d", i)
			continue
		}
		urls = append(urls, u)
	}
	return urls
}

func oidcDiscoveryURL(issuer string) string {
	return strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
}

// oidcIssuerDiscoveryURLs returns the OIDC discovery document URLs of the external OIDC providers.
// A configured discoveryURL overrides the one derived from the issuer URL.
func oidcIssuerDiscoveryURLs(providers []configv1.OIDCProvider) []string {
	var urls []string
	for _, provider := range providers {
		switch {
		case len(provider.Issuer.DiscoveryURL) > 0:
			urls = append(urls, provider.Issuer.DiscoveryURL)
		case len(provider.Issuer.URL) > 0:
			urls = append(urls, oidcDiscoveryURL(provider.Issuer.URL))
		}
	}
	return urls
}

// oidcIssuerCAConfigMapNames returns the deduplicated names of the openshift-config ConfigMaps
// holding the CA bundles of the external OIDC providers.
func oidcIssuerCAConfigMapNames(providers []configv1.OIDCProvider) []string {
	var names []string
	for _, provider := range providers {
		name := provider.Issuer.CertificateAuthority.Name
		if len(name) == 0 || slices.Contains(names, name) {
			continue
		}
		names = append(names, name)
	}
	return names
}
