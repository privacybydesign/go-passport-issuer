package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const validCredentials = `{
	"passport": {"full_credential": "pbdf-staging.pbdf.passport"},
	"driving_licence": {"full_credential": "pbdf-staging.pbdf.drivinglicence"},
	"id_card": {"full_credential": "pbdf-staging.pbdf.idcard"},
	"residence_permit": {"full_credential": "pbdf-staging.pbdf.residencepermit"}
}`

func configWithCredentials(credentials string) []byte {
	return []byte(`{
		"server_config": {"host": "0.0.0.0", "port": 8080},
		"irma_server_url": "https://is.staging.yivi.app",
		"issuer_id": "passport_issuer",
		"jwt_private_key_path": "local-secrets/private.pem",
		"credentials": ` + credentials + `,
		"storage_type": "memory"
	}`)
}

func TestParseConfig_Valid(t *testing.T) {
	config, err := parseConfig(configWithCredentials(validCredentials))
	require.NoError(t, err)
	require.Equal(t, "pbdf-staging.pbdf.residencepermit", config.Credentials.ResidencePermit.FullCredential)
}

// A credential added next to "credentials" instead of inside it used to be
// ignored, leaving that credential without an ID until a user's issuance
// failed at the IRMA server.
func TestParseConfig_RejectsCredentialAtWrongLevel(t *testing.T) {
	config := []byte(`{
		"server_config": {"host": "0.0.0.0", "port": 8080},
		"credentials": {
			"passport": {"full_credential": "pbdf-staging.pbdf.passport"},
			"driving_licence": {"full_credential": "pbdf-staging.pbdf.drivinglicence"},
			"id_card": {"full_credential": "pbdf-staging.pbdf.idcard"}
		},
		"residence_permit": {"full_credential": "pbdf-staging.pbdf.residencepermit"}
	}`)

	_, err := parseConfig(config)
	require.ErrorContains(t, err, `unknown field "residence_permit"`)
}

func TestParseConfig_RejectsUnknownNestedKey(t *testing.T) {
	credentials := `{
		"passport": {"full_credential": "pbdf-staging.pbdf.passport"},
		"driving_licence": {"full_credential": "pbdf-staging.pbdf.drivinglicence"},
		"id_card": {
			"full_credential": "pbdf-staging.pbdf.idcard",
			"residence_permit": {"full_credential": "pbdf-staging.pbdf.residencepermit"}
		}
	}`

	_, err := parseConfig(configWithCredentials(credentials))
	require.ErrorContains(t, err, `unknown field "residence_permit"`)
}

func TestParseConfig_RejectsMissingCredential(t *testing.T) {
	credentials := `{
		"passport": {"full_credential": "pbdf-staging.pbdf.passport"},
		"driving_licence": {"full_credential": "pbdf-staging.pbdf.drivinglicence"},
		"id_card": {"full_credential": "pbdf-staging.pbdf.idcard"}
	}`

	_, err := parseConfig(configWithCredentials(credentials))
	require.ErrorContains(t, err, `credentials.residence_permit.full_credential`)
}

func TestParseConfig_RejectsMalformedCredentialIDs(t *testing.T) {
	for _, id := range []string{"residencepermit", "pbdf.residencepermit", "pbdf-staging..residencepermit", "a.b.c.d"} {
		t.Run(id, func(t *testing.T) {
			credentials := `{
				"passport": {"full_credential": "pbdf-staging.pbdf.passport"},
				"driving_licence": {"full_credential": "pbdf-staging.pbdf.drivinglicence"},
				"id_card": {"full_credential": "pbdf-staging.pbdf.idcard"},
				"residence_permit": {"full_credential": "` + id + `"}
			}`

			_, err := parseConfig(configWithCredentials(credentials))
			require.ErrorContains(t, err, `credentials.residence_permit.full_credential`)
		})
	}
}

func TestParseConfig_RejectsTrailingData(t *testing.T) {
	config := append(configWithCredentials(validCredentials), []byte(` {}`)...)

	_, err := parseConfig(config)
	require.ErrorContains(t, err, "unexpected data after the config object")
}

func TestParseConfig_AgeVerificationOffByDefault(t *testing.T) {
	config, err := parseConfig(configWithCredentials(validCredentials))
	require.NoError(t, err)
	require.Nil(t, config.AgeVerification)
}

func TestParseConfig_AgeVerificationOn(t *testing.T) {
	data := []byte(strings.Replace(string(configWithCredentials(validCredentials)),
		`"storage_type": "memory"`, `"storage_type": "memory", "age_verification": {}`, 1))

	config, err := parseConfig(data)
	require.NoError(t, err)
	require.NotNil(t, config.AgeVerification)
}
