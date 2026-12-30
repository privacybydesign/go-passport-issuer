package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"go-passport-issuer/ageverification"
	"go-passport-issuer/euissuer"

	"github.com/stretchr/testify/require"
)

func TestParseConfig_AgeVerificationOffByDefault(t *testing.T) {
	config, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `}`))
	require.NoError(t, err)
	require.Nil(t, config.AgeVerification)
	require.Nil(t, config.EuIssuer)
}

func TestParseConfig_AgeVerificationOn(t *testing.T) {
	config, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `,
	"eu_issuer": {
		"order_url": "https://issuer.example/credentialOfferReq2",
		"signing_key_path": "/etc/passport-issuer/eu-issuer-signing.key",
		"certificate_chain_path": "/etc/passport-issuer/eu-issuer-signing.pem"
	},
	"age_verification": {"credential_configuration_id": "eu.europa.ec.eudi.age_verification_mdoc"}}`))
	require.NoError(t, err)
	require.Equal(t, "eu.europa.ec.eudi.age_verification_mdoc", config.AgeVerification.CredentialConfigurationId)
	require.Equal(t, "https://issuer.example/credentialOfferReq2", config.EuIssuer.OrderUrl)
}

func ageConfig(eu *euissuer.Config) Config {
	return Config{
		AgeVerification: &ageverification.Config{CredentialConfigurationId: "eu.europa.ec.eudi.age_verification_mdoc"},
		EuIssuer:        eu,
	}
}

func TestSetupAgeVerification_OffWhenNotConfigured(t *testing.T) {
	issuer, ageVerification, err := setupAgeVerification(Config{}, true, "")
	require.NoError(t, err)
	require.True(t, issuer == nil)
	require.Nil(t, ageVerification)
}

func TestSetupAgeVerification_SwitchedOffNeedsNoSettings(t *testing.T) {
	issuer, ageVerification, err := setupAgeVerification(Config{AgeVerification: &ageverification.Config{}}, false, "false")
	require.NoError(t, err)
	require.True(t, issuer == nil)
	require.Nil(t, ageVerification)
}

func TestSetupAgeVerification_SwitchedOnStillChecksTheSettings(t *testing.T) {
	_, _, err := setupAgeVerification(ageConfig(nil), true, "true")
	require.ErrorContains(t, err, "eu_issuer")
}

func TestSetupAgeVerification_UnknownSwitchValueLeavesItOff(t *testing.T) {
	issuer, ageVerification, err := setupAgeVerification(ageConfig(nil), true, "off")
	require.ErrorContains(t, err, "AGE_VERIFICATION_ENABLED")
	require.True(t, issuer == nil)
	require.Nil(t, ageVerification)
}

// A broken age verification setup turns only age verification off; the issuer
// keeps running for the other documents.
func TestSetupAgeVerification_ProblemsLeaveItOff(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.pem")
	unreadable := &euissuer.Config{OrderUrl: "https://issuer.example/credentialOfferReq2", SigningKeyPath: missing, CertificateChainPath: missing}
	for name, tc := range map[string]struct {
		config           Config
		faceVerification bool
		err              string
	}{
		"face verification off": {ageConfig(unreadable), false, "face verification"},
		"no issuer":             {ageConfig(nil), true, "eu_issuer"},
		"no credential":         {Config{AgeVerification: &ageverification.Config{}, EuIssuer: unreadable}, true, "credential_configuration_id"},
		"incomplete issuer":     {ageConfig(&euissuer.Config{}), true, "order_url"},
		"unreadable key":        {ageConfig(unreadable), true, "missing.pem"},
	} {
		t.Run(name, func(t *testing.T) {
			issuer, ageVerification, err := setupAgeVerification(tc.config, tc.faceVerification, "")
			require.ErrorContains(t, err, tc.err)
			require.True(t, issuer == nil, "a nil interface, not a typed nil")
			require.Nil(t, ageVerification)
		})
	}
}

func TestAgeVerificationConfigWhenOn(t *testing.T) {
	rec := httptest.NewRecorder()
	handleAgeVerificationConfig(&ServerState{ageVerification: &ageverification.Config{}}, rec,
		httptest.NewRequest(http.MethodGet, "/api/age-verification-config", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	// The app counts only this body as on: a passport issuer without this route
	// answers unknown paths with its web page, also with 200.
	require.JSONEq(t, `{"enabled": true}`, rec.Body.String())
}

func TestAgeVerificationConfigNotFoundWhenOff(t *testing.T) {
	rec := httptest.NewRecorder()
	handleAgeVerificationConfig(&ServerState{}, rec,
		httptest.NewRequest(http.MethodGet, "/api/age-verification-config", nil))
	require.Equal(t, http.StatusNotFound, rec.Code)
}

func TestAgeVerificationConfigRouteIsGetOnly(t *testing.T) {
	srv, err := NewServer(&ServerState{ageVerification: &ageverification.Config{}}, ServerConfig{})
	require.NoError(t, err)

	get := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/api/age-verification-config", nil))
	require.Equal(t, http.StatusOK, get.Code)
	require.Contains(t, get.Body.String(), "enabled")

	// POST falls through to the page handler, so it is not answered with the config.
	post := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/api/age-verification-config", nil))
	require.NotContains(t, post.Body.String(), "enabled")

	off, err := NewServer(&ServerState{}, ServerConfig{})
	require.NoError(t, err)
	missing := httptest.NewRecorder()
	off.server.Handler.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/api/age-verification-config", nil))
	require.Equal(t, http.StatusNotFound, missing.Code)
}
