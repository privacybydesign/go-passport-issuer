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
	config, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `, "age_verification": {
		"order_url": "https://issuer.example/openid4vci/order",
		"order_token": "secret",
		"credential_configuration_id": "proof_of_age"
	}}`))
	require.NoError(t, err)
	require.Equal(t, "proof_of_age", config.AgeVerification.CredentialConfigurationId)
}

func TestParseConfig_AgeVerificationWithoutOrderSettingsIsRefused(t *testing.T) {
	_, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `, "age_verification": {}}`))
	require.ErrorContains(t, err, "order_url")
}
