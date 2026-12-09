package openid4vci

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/privacybydesign/irmago/eudi/metadata"
	"github.com/privacybydesign/irmago/eudi/oauth2"
	wallet "github.com/privacybydesign/irmago/eudi/openid4vci"
	"github.com/stretchr/testify/require"
)

const testConfigJson = `{
  "issuer_url": "https://issuer.example/",
  "batch_size": 30,
  "credential_configurations": {
    "proof_of_age": {
      "format": "mso_mdoc",
      "scope": "proof_of_age",
      "doctype": "eu.europa.ec.av.1",
      "cryptographic_binding_methods_supported": ["cose_key"],
      "credential_signing_alg_values_supported": [-7],
      "proof_types_supported": {
        "jwt": { "proof_signing_alg_values_supported": ["ES256"] }
      },
      "credential_metadata": {
        "claims": [{ "path": ["eu.europa.ec.av.1", "age_over_18"] }]
      }
    }
  }
}`

func testConfig(t *testing.T) Config {
	t.Helper()
	var cfg Config
	require.NoError(t, json.Unmarshal([]byte(testConfigJson), &cfg))
	return cfg
}

func get(t *testing.T, cfg Config, path string) *httptest.ResponseRecorder {
	t.Helper()
	router := mux.NewRouter()
	RegisterRoutes(router, cfg, newMemoryStorage(), nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestCredentialIssuerMetadata(t *testing.T) {
	rec := get(t, testConfig(t), "/.well-known/openid-credential-issuer")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))

	var m metadata.CredentialIssuerMetadata
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &m))

	require.Equal(t, "https://issuer.example", m.CredentialIssuer)
	require.Equal(t, "https://issuer.example/openid4vci/credential", m.CredentialEndpoint)
	require.Equal(t, "https://issuer.example/openid4vci/nonce", m.NonceEndpoint)
	require.NotNil(t, m.BatchCredentialIssuance)
	require.EqualValues(t, 30, m.BatchCredentialIssuance.BatchSize)

	poa, ok := m.CredentialConfigurationsSupported["proof_of_age"]
	require.True(t, ok)
	require.Equal(t, "eu.europa.ec.av.1", poa.Doctype)

	// The Yivi wallet runs these same checks before it requests a credential.
	require.NoError(t, (&wallet.CredentialIssuerMetadataValidator{}).Verify(m))
	require.NoError(t, (&wallet.CredentialConfigurationValidator{}).Verify(&poa))
	_, err := (&wallet.CredentialConfigurationValidator{}).ValidateAndGetSupportedFeatures(&poa)
	require.NoError(t, err)
}

func TestCredentialIssuerMetadataOmitsBatchOfOne(t *testing.T) {
	cfg := testConfig(t)
	cfg.BatchSize = 1

	var raw map[string]any
	require.NoError(t, json.Unmarshal(get(t, cfg, "/.well-known/openid-credential-issuer").Body.Bytes(), &raw))
	require.NotContains(t, raw, "batch_credential_issuance")
}

func TestAuthorizationServerMetadata(t *testing.T) {
	rec := get(t, testConfig(t), "/.well-known/oauth-authorization-server")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))

	var as oauth2.AuthorizationServerMetadata
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &as))

	require.Equal(t, "https://issuer.example", as.Issuer)
	require.Equal(t, "https://issuer.example/openid4vci/token", as.TokenEndpoint)
	require.Equal(t, "https://issuer.example/openid4vci/authorize", as.AuthorizationEndpoint)
	require.Equal(t, []string{"proof_of_age"}, as.ScopesSupported)
	require.Equal(t, []string{"code"}, as.ResponseTypesSupported)
	require.Equal(t, []string{"S256"}, as.CodeChallengeMethodsSupported)
	require.True(t, as.SupportsGrantType(oauth2.GrantTypeAuthorizationCode))
	require.True(t, as.SupportsGrantType(oauth2.GrantTypePreAuthorizedCode))
}
