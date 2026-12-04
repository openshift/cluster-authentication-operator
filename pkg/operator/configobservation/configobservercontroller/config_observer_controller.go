package configobservation

import (
	"fmt"

	"k8s.io/apimachinery/pkg/util/sets"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"

	configv1 "github.com/openshift/api/config/v1"
	"github.com/openshift/api/features"
	configinformers "github.com/openshift/client-go/config/informers/externalversions"
	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/configobserver"
	"github.com/openshift/library-go/pkg/operator/configobserver/apiserver"
	libgoetcd "github.com/openshift/library-go/pkg/operator/configobserver/etcd"
	"github.com/openshift/library-go/pkg/operator/configobserver/featuregates"
	encryptobserver "github.com/openshift/library-go/pkg/operator/encryption/observer"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/resourcesynccontroller"
	"github.com/openshift/library-go/pkg/operator/v1helpers"

	"github.com/openshift/cluster-authentication-operator/pkg/operator/configobservation"
	observeauthentication "github.com/openshift/cluster-authentication-operator/pkg/operator/configobservation/authentication"
	observeoauth "github.com/openshift/cluster-authentication-operator/pkg/operator/configobservation/oauth"
)

const (
	OAuthAPIServerConfigPrefix = "oauthAPIServer"
)

func NewConfigObserverController(
	operatorClient v1helpers.OperatorClient,
	kubeInformersForNamespaces v1helpers.KubeInformersForNamespaces,
	configInformer configinformers.SharedInformerFactory,
	resourceSyncer resourcesynccontroller.ResourceSyncer,
	eventRecorder events.Recorder,
	featureGateAccessor featuregates.FeatureGateAccess,
) factory.Controller {

	preRunCacheSynced := []cache.InformerSynced{
		operatorClient.Informer().HasSynced,

		// for cors, audiences and tls observers
		configInformer.Config().V1().APIServers().Informer().HasSynced,
		configInformer.Config().V1().Authentications().Informer().HasSynced,
		configInformer.Config().V1().OAuths().Informer().HasSynced,

		// for etcd observer (reads the etcd-endpoints ConfigMap)
		kubeInformersForNamespaces.InformersFor(libgoetcd.EtcdEndpointNamespace).Core().V1().ConfigMaps().Informer().HasSynced,

		// for encryption-config observer
		kubeInformersForNamespaces.InformersFor("openshift-oauth-apiserver").Core().V1().Secrets().Informer().HasSynced,
	}

	informers := []factory.Informer{
		operatorClient.Informer(),

		// for cors, audiences and tls observers
		configInformer.Config().V1().APIServers().Informer(),
		configInformer.Config().V1().Authentications().Informer(),
		configInformer.Config().V1().OAuths().Informer(),

		// for etcd observer (reads the etcd-endpoints ConfigMap)
		kubeInformersForNamespaces.InformersFor(libgoetcd.EtcdEndpointNamespace).Core().V1().ConfigMaps().Informer(),

		// for encryption-config observer
		kubeInformersForNamespaces.InformersFor("openshift-oauth-apiserver").Core().V1().Secrets().Informer(),
	}

	observers := []configobserver.ObserveConfigFunc{}
	for _, o := range []configobserver.ObserveConfigFunc{
		apiserver.ObserveAdditionalCORSAllowedOriginsToArguments,
		func(listers configobserver.Listers, recorder events.Recorder, existingConfig map[string]interface{}) (observedConfig map[string]interface{}, errs []error) {
			featureGate, err := featureGateAccessor.CurrentFeatureGates()
			if err != nil {
				return existingConfig, []error{fmt.Errorf("failed to get current feature gates: %w", err)}
			}
			if !featureGate.Enabled(features.FeatureGateTLSGroupPreferences) {
				return apiserver.ObserveTLSSecurityProfileToArguments(
					listers,
					recorder,
					existingConfig,
				)
			}

			return apiserver.ObserveTLSSecurityProfileWithGroupsConversionToArguments(
				listers,
				recorder,
				existingConfig,
			)
		},
		observeauthentication.ObserveAPIAudiences,
		observeoauth.ObserveAccessTokenInactivityTimeout,
		libgoetcd.ObserveStorageURLsToArguments,
		encryptobserver.NewEncryptionConfigObserver("openshift-oauth-apiserver", "/var/run/secrets/encryption-config/encryption-config"),
		featuregates.NewObserveFeatureFlagsFunc(
			sets.New(
				configv1.FeatureGateName("CBORServingAndStorage"),
				configv1.FeatureGateName("ClientsAllowCBOR"),
				configv1.FeatureGateName("ClientsPreferCBOR"),
			),
			nil,
			[]string{"apiServerArguments", "feature-gates"},
			featureGateAccessor,
		),
	} {
		observers = append(observers,
			configobserver.WithPrefix(o, OAuthAPIServerConfigPrefix))
	}

	return configobserver.NewNestedConfigObserver(
		"oauth-apiserver",
		operatorClient,
		eventRecorder,
		configobservation.Listers{
			APIServerLister_:  configInformer.Config().V1().APIServers().Lister(),
			AuthConfigLister_: configInformer.Config().V1().Authentications().Lister(),
			ConfigMapLister_:  kubeInformersForNamespaces.ConfigMapLister(),
			// The etcd storage-URL observer reads the etcd-endpoints ConfigMap. Its legacy
			// host-etcd-2 Endpoints fallback only runs on pre-4.5 clusters and is unreachable
			// here. Feed a non-watching, empty lister so the operator no longer opens a
			// deprecated core/v1 Endpoints LIST/WATCH, while still satisfying
			// libgoetcd.EndpointsLister and letting the dead fallback fail gracefully
			// (NotFound) rather than panic. See OCPBUGS-120740.
			EndpointsLister_:   corev1listers.NewEndpointsLister(cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})),
			OAuthLister_:       configInformer.Config().V1().OAuths().Lister(),
			SecretLister_:      kubeInformersForNamespaces.SecretLister(),
			ResourceSync:       resourceSyncer,
			PreRunCachesSynced: preRunCacheSynced,
		},
		informers,
		[]string{OAuthAPIServerConfigPrefix},
		"OAuthAPIServer",
		observers...,
	)
}
