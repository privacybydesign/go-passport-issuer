package main

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"go-passport-issuer/ageverification"
	"go-passport-issuer/models"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/document"
	"github.com/stretchr/testify/require"
)

const ageVerificationUrl = "http://localhost:8081/api/age-verification"

// The face check needs a chip portrait to compare.
type docWithPortraitValidator struct{ fakeValidator }

func (docWithPortraitValidator) PassivePassport(_ models.ValidationRequest, _ *cms.CombinedCertPool) (document.Document, error) {
	var doc document.Document
	doc.Mf.Lds1.Dg2 = &document.DG2{Images: []document.DG2Image{{Image: []byte{1, 2, 3}}}}
	return doc, nil
}

type fakeCredentialIssuer struct {
	credentialId string
	claims       map[string]any
	called       bool
	err          error
}

const fakeCredentialOffer = `{"credential_issuer":"https://issuer.example"}`

func (f *fakeCredentialIssuer) Order(credentialConfigurationId string, claims map[string]any) (string, string, error) {
	f.called, f.credentialId, f.claims = true, credentialConfigurationId, claims
	if f.err != nil {
		return "", "", f.err
	}
	return fakeCredentialOffer, "12345", nil
}

type failingPassiveValidator struct{ docWithPortraitValidator }

func (failingPassiveValidator) PassivePassport(_ models.ValidationRequest, _ *cms.CombinedCertPool) (document.Document, error) {
	return document.Document{}, errors.New("passive authentication failed")
}

type failingActiveValidator struct{ docWithPortraitValidator }

func (failingActiveValidator) ActivePassport(_ models.ValidationRequest, _ document.Document) (bool, error) {
	return false, errors.New("active authentication failed")
}

func startAgeVerificationServer(t *testing.T, order *fakeCredentialIssuer, face FaceVerificationClient, dateOfBirth time.Time) TokenStorage {
	return startAgeVerificationServerWithValidator(t, order, face, passportBornOn(dateOfBirth), docWithPortraitValidator{})
}

func passportBornOn(dateOfBirth time.Time) models.PassportData {
	return models.PassportData{DocumentType: "P", DateOfBirth: dateOfBirth, DateOfExpiry: testDateOfExpiry}
}

func startAgeVerificationServerWithValidator(t *testing.T, order *fakeCredentialIssuer, face FaceVerificationClient, data models.PassportData, validator DocumentValidator) TokenStorage {
	storage := NewInMemoryTokenStorage()
	startTestServerWithState(t, &ServerState{
		tokenStorage:           storage,
		passportCertPool:       &cms.CombinedCertPool{},
		documentValidator:      validator,
		converter:              fakeConverter{passportData: &data},
		faceVerificationClient: face,
		credentialIssuer:       order,
		ageVerification:        &ageverification.Config{CredentialConfigurationId: "eu.europa.ec.eudi.age_verification_mdoc"},
	})
	return storage
}

func matchingFace() *fakeFaceClient {
	return &fakeFaceClient{
		livenessResp: &LivenessStatus{Confirmed: true},
		matchResp:    &FaceMatchResponse{Matched: true, Similarity: 0.9},
	}
}

func ageRequest(t *testing.T) models.ValidationRequest {
	session, nonce := startValidation(t)
	req := newReq(session, nonce)
	req.LivenessTransactionId = "txn-1"
	return req
}

// Not the web page with 200: an app that still shows proof of age when the
// switch goes off gets a clear error instead of a parse error.
func TestAgeVerification_OffAnswersNotFound(t *testing.T) {
	startTestServer(t, NewInMemoryTokenStorage())
	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
	mustStatus(t, resp, http.StatusNotFound, body)
	require.Equal(t, "age verification is off\n", string(body))
}

func TestAgeVerification_ReturnsOfferAndUsesSessionOnce(t *testing.T) {
	order := &fakeCredentialIssuer{}
	storage := startAgeVerificationServer(t, order, matchingFace(), time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))
	req := ageRequest(t)

	resp, body, answer := postJSON[map[string]string](t, ageVerificationUrl, req)
	mustStatus(t, resp, http.StatusOK, body)
	offer := ageverification.NewOffer(fakeCredentialOffer, "12345")
	require.Equal(t, map[string]string{
		"openid_credential_offer_uri": offer.OpenIdUri,
		"av_vci_uri":                  offer.AvUri,
		"tx_code":                     "12345",
	}, *answer, "the app reads these names")
	require.Equal(t, "eu.europa.ec.eudi.age_verification_mdoc", order.credentialId)
	require.Equal(t, ageverification.AgeClaims(time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC), time.Now()), order.claims)

	_, err := storage.RetrieveToken(req.SessionId)
	require.Error(t, err)
	resp, body, _ = postJSON[map[string]any](t, ageVerificationUrl, req)
	mustStatus(t, resp, http.StatusBadRequest, body)
}

func TestAgeVerification_FailedOrderKeepsTheSession(t *testing.T) {
	order := &fakeCredentialIssuer{err: errors.New("issuer down")}
	storage := startAgeVerificationServer(t, order, matchingFace(), time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))
	req := ageRequest(t)

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, req)
	mustStatus(t, resp, http.StatusBadGateway, body)
	_, err := storage.RetrieveToken(req.SessionId)
	require.NoError(t, err, "the session is not used up: after a new face check the app can try again")
}

func TestAgeVerification_UnderEighteenOrdersFalse(t *testing.T) {
	order := &fakeCredentialIssuer{}
	startAgeVerificationServer(t, order, matchingFace(), time.Now().AddDate(-10, 0, 0))

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
	mustStatus(t, resp, http.StatusOK, body)
	require.Equal(t, false, order.claims["age_over_18"])
	require.Len(t, order.claims, 13)
}

func TestAgeVerification_ExpiredDocumentOrdersNothing(t *testing.T) {
	order := &fakeCredentialIssuer{}
	expired := passportBornOn(time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))
	expired.DateOfExpiry = time.Now().AddDate(0, 0, -2)
	startAgeVerificationServerWithValidator(t, order, matchingFace(), expired, docWithPortraitValidator{})

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
	mustStatus(t, resp, http.StatusBadRequest, body)
	require.Equal(t, ErrorDocumentExpired, string(body))
	require.False(t, order.called)
}

func TestAgeVerification_FaceMismatchOrdersNothing(t *testing.T) {
	order := &fakeCredentialIssuer{}
	face := &fakeFaceClient{
		livenessResp: &LivenessStatus{Confirmed: true},
		matchResp:    &FaceMatchResponse{Matched: false, Similarity: 0.2},
	}
	startAgeVerificationServer(t, order, face, time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
	mustStatus(t, resp, http.StatusBadRequest, body)
	require.False(t, order.called)
}

func TestAgeVerification_FaceVerificationOffOrdersNothing(t *testing.T) {
	order := &fakeCredentialIssuer{}
	startAgeVerificationServer(t, order, nil, time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
	mustStatus(t, resp, http.StatusInternalServerError, body)
	require.False(t, order.called)
}

func TestAgeVerification_NoLivenessTransactionOrdersNothing(t *testing.T) {
	order := &fakeCredentialIssuer{}
	startAgeVerificationServer(t, order, matchingFace(), time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))
	req := ageRequest(t)
	req.LivenessTransactionId = ""

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, req)
	mustStatus(t, resp, http.StatusBadRequest, body)
	require.False(t, order.called)
}

func TestAgeVerification_FailedChipCheckOrdersNothing(t *testing.T) {
	for name, validator := range map[string]DocumentValidator{"PA": failingPassiveValidator{}, "AA": failingActiveValidator{}} {
		t.Run(name, func(t *testing.T) {
			order := &fakeCredentialIssuer{}
			startAgeVerificationServerWithValidator(t, order, matchingFace(), passportBornOn(time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)), validator)

			resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
			mustStatus(t, resp, http.StatusBadRequest, body)
			require.False(t, order.called)
		})
	}
}
