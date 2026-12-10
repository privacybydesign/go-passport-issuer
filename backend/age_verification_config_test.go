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
	config, err := parseConfig([]byte(`{"credentials": ` + validCredentials + `, "age_verification": {}}`))
	require.NoError(t, err)
	require.NotNil(t, config.AgeVerification)
}
