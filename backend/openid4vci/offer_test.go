package openid4vci

import (
	"bytes"
	"image/png"
	"net/http"
	"net/url"
	"regexp"
	"testing"

	wallet "github.com/privacybydesign/irmago/eudi/openid4vci"
	"github.com/stretchr/testify/require"
)

// parseOffer reads an offer URI the way irmago's wallet does.
func parseOffer(t *testing.T, uri, scheme string) *wallet.CredentialOffer {
	t.Helper()
	u, err := url.Parse(uri)
	require.NoError(t, err)
	require.Equal(t, scheme, u.Scheme)
	offer, err := (&wallet.Client{}).ParseAndValidateCredentialOffer(u.Query().Get("credential_offer"))
	require.NoError(t, err)
	return offer
}

func TestOfferCanBeRedeemedAtTheTokenEndpoint(t *testing.T) {
	store := newMemoryStorage()
	offer, err := NewOffer(store, testConfig(t), Session{DateOfBirth: testDateOfBirth}, false)
	require.NoError(t, err)
	require.Empty(t, offer.TxCode)

	parsed := parseOffer(t, offer.OpenIdUri, "openid-credential-offer")
	require.Equal(t, "https://issuer.example", parsed.CredentialIssuer)
	require.Equal(t, []string{"proof_of_age"}, parsed.CredentialConfigurationIds)
	require.NotNil(t, parsed.Grants.PreAuthorizedCodeGrant)
	require.Nil(t, parsed.Grants.PreAuthorizedCodeGrant.TxCode)

	rec := postToken(t, store, preAuthForm(parsed.Grants.PreAuthorizedCodeGrant.PreAuthorizedCode))
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestOfferAvUriCarriesTheSameOffer(t *testing.T) {
	offer, err := NewOffer(newMemoryStorage(), testConfig(t), Session{DateOfBirth: testDateOfBirth}, false)
	require.NoError(t, err)

	openId := parseOffer(t, offer.OpenIdUri, "openid-credential-offer")
	av := parseOffer(t, offer.AvUri, "av")
	require.Equal(t, openId, av)
}

func TestOfferWithTxCode(t *testing.T) {
	store := newMemoryStorage()
	offer, err := NewOffer(store, testConfig(t), Session{DateOfBirth: testDateOfBirth}, true)
	require.NoError(t, err)
	require.Regexp(t, regexp.MustCompile(`^[0-9]{6}$`), offer.TxCode)

	grant := parseOffer(t, offer.OpenIdUri, "openid-credential-offer").Grants.PreAuthorizedCodeGrant
	require.NotNil(t, grant.TxCode)
	require.Equal(t, wallet.TransactionCodeInputMode("numeric"), *grant.TxCode.InputMode)
	require.Equal(t, 6, *grant.TxCode.Length)
	// The PIN reaches the user apart from the offer, never inside it.
	require.NotContains(t, offer.OpenIdUri, offer.TxCode)

	form := preAuthForm(grant.PreAuthorizedCode)
	form.Set("tx_code", offer.TxCode)
	require.Equal(t, http.StatusOK, postToken(t, store, form).Code)
}

func TestOffersUseDifferentCodes(t *testing.T) {
	store := newMemoryStorage()
	a, err := NewOffer(store, testConfig(t), Session{DateOfBirth: testDateOfBirth}, false)
	require.NoError(t, err)
	b, err := NewOffer(store, testConfig(t), Session{DateOfBirth: testDateOfBirth}, false)
	require.NoError(t, err)
	require.NotEqual(t,
		parseOffer(t, a.OpenIdUri, "openid-credential-offer").Grants.PreAuthorizedCodeGrant.PreAuthorizedCode,
		parseOffer(t, b.OpenIdUri, "openid-credential-offer").Grants.PreAuthorizedCodeGrant.PreAuthorizedCode)
}

func TestOfferStorageFailure(t *testing.T) {
	_, err := NewOffer(&failingStorage{}, testConfig(t), Session{DateOfBirth: testDateOfBirth}, false)
	require.Error(t, err)
}

func TestQrCodeIsAPng(t *testing.T) {
	offer, err := NewOffer(newMemoryStorage(), testConfig(t), Session{DateOfBirth: testDateOfBirth}, false)
	require.NoError(t, err)

	img, err := QrCodePng(offer.AvUri)
	require.NoError(t, err)
	_, err = png.Decode(bytes.NewReader(img))
	require.NoError(t, err)
}
