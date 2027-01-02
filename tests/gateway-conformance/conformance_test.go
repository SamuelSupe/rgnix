package conformance

import (
	"os"
	"testing"

	"k8s.io/apimachinery/pkg/util/sets"
	"sigs.k8s.io/gateway-api/conformance"
	confv1 "sigs.k8s.io/gateway-api/conformance/apis/v1"
	"sigs.k8s.io/gateway-api/conformance/utils/suite"
	"sigs.k8s.io/gateway-api/pkg/features"
)

// rgnixSupportedFeatures enumerates the Gateway API v1.6.1 core and extended
// features implemented by rgnix (aligned with docs/gateway-conformance.md).
func rgnixSupportedFeatures() sets.Set[features.FeatureName] {
	return sets.New(
		// Core HTTP, gRPC & TLS profile features
		features.SupportGateway,
		features.SupportReferenceGrant,
		features.SupportHTTPRoute,
		features.SupportGRPCRoute,
		features.SupportTLSRoute,
		features.SupportTCPRoute,
		features.SupportBackendTLSPolicy,
		features.SupportBackendTLSPolicySANValidation,
		// Extended Gateway & HTTPRoute features supported by rgnix
		features.SupportGatewayPort8080,
		features.SupportGatewayHTTPListenerIsolation,
		features.SupportGatewayHTTPSListenerDetectMisdirectedRequests,
		features.SupportGatewayInfrastructurePropagation,
		features.SupportGatewayFrontendClientCertificateValidation,
		features.SupportHTTPRouteQueryParamMatching,
		features.SupportHTTPRouteMethodMatching,
		features.SupportHTTPRouteResponseHeaderModification,
		features.SupportHTTPRoutePortRedirect,
		features.SupportHTTPRouteSchemeRedirect,
		features.SupportHTTPRoutePathRedirect,
		features.SupportHTTPRoute303RedirectStatusCode,
		features.SupportHTTPRoute307RedirectStatusCode,
		features.SupportHTTPRoute308RedirectStatusCode,
		features.SupportHTTPRouteHostRewrite,
		features.SupportHTTPRoutePathRewrite,
		features.SupportHTTPRouteRequestMirror,
		features.SupportHTTPRouteRequestMultipleMirrors,
		features.SupportHTTPRouteRequestPercentageMirror,
		features.SupportHTTPRouteCORS,
		features.SupportHTTPRouteRequestTimeout,
		features.SupportHTTPRouteBackendTimeout,
		features.SupportHTTPRouteParentRefPort,
		features.SupportHTTPRouteBackendProtocolH2C,
		features.SupportHTTPRouteBackendProtocolWebSocket,
		features.SupportHTTPRouteRetry,
		features.SupportHTTPRouteRetryBackendTimeout,
		features.SupportHTTPRouteRetryConnectionError,
	)
}

func rgnixImplementation() confv1.Implementation {
	version := os.Getenv("RGNIX_VERSION")
	if version == "" {
		version = "2.4.0"
	}
	return confv1.Implementation{
		Organization: "SamuelSupe",
		Project:      "rgnix",
		URL:          "https://github.com/SamuelSupe/rgnix",
		Version:      version,
		Contact:      []string{"@SamuelSupe"},
	}
}

func rgnixConformanceProfiles() sets.Set[suite.ConformanceProfileName] {
	return sets.New(
		suite.GatewayHTTPConformanceProfileName,
		suite.GatewayGRPCConformanceProfileName,
		suite.GatewayTLSConformanceProfileName,
	)
}

// TestRgnixConformanceProfileInventory verifies offline that rgnix's declared
// Implementation metadata, ConformanceProfiles, and SupportedFeatures satisfy
// Gateway API v1.6.1 schema contracts (safe to run without a Kubernetes cluster).
func TestRgnixConformanceProfileInventory(t *testing.T) {
	impl := rgnixImplementation()
	if err := impl.Validate(); err != nil {
		t.Fatalf("rgnix Implementation metadata failed validation: %v", err)
	}

	supported := rgnixSupportedFeatures()
	for _, core := range []features.FeatureName{
		features.SupportGateway,
		features.SupportReferenceGrant,
		features.SupportHTTPRoute,
		features.SupportGRPCRoute,
		features.SupportBackendTLSPolicy,
	} {
		if !supported.Has(core) {
			t.Fatalf("expected core feature %q in rgnixSupportedFeatures", core)
		}
	}

	// Ensure explicitly out-of-scope features (per docs/gateway-conformance.md) are not falsely claimed.
	for _, excluded := range []features.FeatureName{
		features.SupportUDPRoute,
		features.SupportListenerSet,
		features.SupportMesh,
	} {
		if supported.Has(excluded) {
			t.Fatalf("out-of-scope feature %q must not be claimed in rgnixSupportedFeatures", excluded)
		}
	}
}

// TestGatewayAPIConformance runs the upstream Gateway API v1.6.1 conformance
// test suite against a live Kubernetes cluster configured with rgnix.
//
// Invoke via scripts/gateway_conformance.py or directly:
//
//	go test -v -timeout 30m -run TestGatewayAPIConformance ./tests/gateway-conformance \
//	  -gateway-class=rgnix -report-output=conformance-report.yaml
func TestGatewayAPIConformance(t *testing.T) {
	if os.Getenv("RGNIX_GATEWAY_CONFORMANCE") != "1" {
		t.Skip("set RGNIX_GATEWAY_CONFORMANCE=1 (or run scripts/gateway_conformance.py) to execute against a live Kubernetes cluster")
	}

	opts := conformance.DefaultOptions(t)
	if opts.GatewayClassName == "" || opts.GatewayClassName == "gateway-conformance" {
		opts.GatewayClassName = "rgnix"
	}
	if opts.Implementation.Organization == "" {
		opts.Implementation = rgnixImplementation()
	}
	if len(opts.ConformanceProfiles) == 0 {
		opts.ConformanceProfiles = sets.List(rgnixConformanceProfiles())
	}
	if len(opts.SupportedFeatures) == 0 && !opts.EnableAllSupportedFeatures {
		opts.SupportedFeatures = sets.List(rgnixSupportedFeatures())
	}

	conformance.RunConformanceWithOptions(t, opts)
}
