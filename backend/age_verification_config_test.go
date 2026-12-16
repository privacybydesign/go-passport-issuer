package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseConfig_AgeVerificationOffByDefault(t *testing.T) {
	config, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `}`))
	require.NoError(t, err)
	require.Nil(t, config.AgeVerification)
}

func TestParseConfig_AgeVerificationOn(t *testing.T) {
	config, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `, "age_verification": {"eu_issuer": {
		"order_url": "https://issuer.example/credentialOfferReq2",
		"credential_configuration_id": "eu.europa.ec.eudi.age_verification_mdoc",
		"signing_key_path": "/etc/passport-issuer/age-signing.key",
		"certificate_chain_path": "/etc/passport-issuer/age-signing.pem"
	}}}`))
	require.NoError(t, err)
	require.Equal(t, "eu.europa.ec.eudi.age_verification_mdoc", config.AgeVerification.EuIssuer.CredentialConfigurationId)
}

func TestParseConfig_AgeVerificationWithoutIssuerIsRefused(t *testing.T) {
	_, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `, "age_verification": {}}`))
	require.ErrorContains(t, err, "eu_issuer")
}

func TestParseConfig_AgeVerificationWithoutOrderSettingsIsRefused(t *testing.T) {
	_, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `, "age_verification": {"eu_issuer": {}}}`))
	require.ErrorContains(t, err, "order_url")
}
