package ageverification

import (
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func date(y int, m time.Month, d int) time.Time {
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func TestOver18(t *testing.T) {
	now := time.Date(2028, 6, 15, 10, 0, 0, 0, time.UTC)
	require.True(t, AgeOver(18, date(2010, 6, 15), now))
	require.True(t, AgeOver(18, date(2010, 6, 14), now))
	require.False(t, AgeOver(18, date(2010, 6, 16), now))
}

func TestOver18_NotADayEarlyOnFebruary29(t *testing.T) {
	require.False(t, AgeOver(18, date(2010, 3, 1), date(2028, 2, 29)))
	require.True(t, AgeOver(18, date(2010, 2, 28), date(2028, 2, 29)))
}

func TestOver18_BornOnFebruary29(t *testing.T) {
	require.False(t, AgeOver(18, date(2008, 2, 29), date(2026, 2, 28)))
	require.True(t, AgeOver(18, date(2008, 2, 29), date(2026, 3, 1)))
}

func TestAgeClaims_AllPublishedLimitsFromTheDateOfBirth(t *testing.T) {
	fortyFive := AgeClaims(date(1981, 6, 15), date(2026, 6, 15))
	require.Equal(t, map[string]any{
		"age_over_13": true, "age_over_15": true, "age_over_16": true, "age_over_18": true,
		"age_over_21": true, "age_over_23": true, "age_over_25": true, "age_over_27": true,
		"age_over_28": true, "age_over_40": true, "age_over_60": false, "age_over_65": false,
		"age_over_67": false,
	}, fortyFive)
}

func TestAgeClaims_ZeroDateOfBirthIsUnderEveryLimit(t *testing.T) {
	for limit, over := range AgeClaims(time.Time{}, date(2028, 6, 15)) {
		require.Equal(t, false, over, limit)
	}
}

func TestOver18_ZeroDateOfBirthIsNotAdult(t *testing.T) {
	require.False(t, AgeOver(18, time.Time{}, date(2028, 6, 15)))
}

const credentialOffer = `{"credential_issuer":"https://issuer.example","credential_configuration_ids":["eu.europa.ec.eudi.age_verification_mdoc"]}`

func TestNewOffer_LinksCarryTheOfferAndNotTheCode(t *testing.T) {
	offer := NewOffer(credentialOffer, "12345")
	require.Equal(t, "12345", offer.TxCode)

	openId, err := url.Parse(offer.OpenIdUri)
	require.NoError(t, err)
	require.Equal(t, "openid-credential-offer", openId.Scheme)
	av, err := url.Parse(offer.AvUri)
	require.NoError(t, err)
	require.Equal(t, "av-vci", av.Scheme)
	require.Equal(t, openId.RawQuery, av.RawQuery)
	require.JSONEq(t, credentialOffer, openId.Query().Get("credential_offer"))
	require.NotContains(t, offer.OpenIdUri, "12345")
}

func TestIsEnabled(t *testing.T) {
	on, off := true, false
	require.True(t, Config{}.IsEnabled(), "without enabled, age verification is on")
	require.True(t, Config{Enabled: &on}.IsEnabled())
	require.False(t, Config{Enabled: &off}.IsEnabled())
}

func TestValidate(t *testing.T) {
	require.NoError(t, Config{CredentialConfigurationId: "eu.europa.ec.eudi.age_verification_mdoc"}.Validate())
	require.ErrorContains(t, Config{}.Validate(), "credential_configuration_id")
}
