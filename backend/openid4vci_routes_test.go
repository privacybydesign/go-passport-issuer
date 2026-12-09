package main

import (
	"go-passport-issuer/openid4vci"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func getWellKnownIssuer(t *testing.T, state *ServerState) *httptest.ResponseRecorder {
	t.Helper()
	srv, err := NewServer(state, ServerConfig{})
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/openid-credential-issuer", nil))
	return rec
}

func TestOpenId4VciMetadataServedWhenConfigured(t *testing.T) {
	rec := getWellKnownIssuer(t, &ServerState{
		openId4Vci: &openid4vci.Config{IssuerUrl: "https://issuer.example"},
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"credential_issuer":"https://issuer.example"`)
}

func TestOpenId4VciMetadataNotServedWithoutConfig(t *testing.T) {
	rec := getWellKnownIssuer(t, &ServerState{})
	require.NotContains(t, rec.Body.String(), "credential_issuer")
}

func TestParseConfig_ReadsOpenId4Vci(t *testing.T) {
	config, err := parseConfig([]byte(`{
		"server_config": {"host": "0.0.0.0", "port": 8080},
		"credentials": ` + validCredentials + `,
		"storage_type": "memory",
		"openid4vci": {
			"issuer_url": "https://issuer.example",
			"batch_size": 30,
			"credential_configurations": {
				"proof_of_age": {
					"format": "mso_mdoc",
					"doctype": "eu.europa.ec.av.1",
					"credential_signing_alg_values_supported": [-7]
				}
			}
		}
	}`))
	require.NoError(t, err)
	require.NotNil(t, config.OpenId4Vci)
	require.Equal(t, "eu.europa.ec.av.1", config.OpenId4Vci.CredentialConfigurations["proof_of_age"].Doctype)
}
