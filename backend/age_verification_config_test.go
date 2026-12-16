package main

import (
	"testing"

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

func TestParseConfig_AgeVerificationWithoutIssuerIsRefused(t *testing.T) {
	_, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `,
	"age_verification": {"credential_configuration_id": "eu.europa.ec.eudi.age_verification_mdoc"}}`))
	require.ErrorContains(t, err, "eu_issuer")
}

func TestParseConfig_AgeVerificationWithoutCredentialIsRefused(t *testing.T) {
	_, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `,
	"eu_issuer": {"order_url": "https://issuer.example/credentialOfferReq2", "signing_key_path": "k", "certificate_chain_path": "c"},
	"age_verification": {}}`))
	require.ErrorContains(t, err, "credential_configuration_id")
}

func TestParseConfig_EuIssuerWithoutOrderSettingsIsRefused(t *testing.T) {
	_, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `, "eu_issuer": {}}`))
	require.ErrorContains(t, err, "order_url")
}
