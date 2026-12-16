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

type fakeAgeIssuer struct {
	claims map[string]any
	called bool
	err    error
}

var fakeOffer = ageverification.Offer{
	OpenIdUri: "openid-credential-offer://?credential_offer=x",
	AvUri:     "av-vci://?credential_offer=x",
	TxCode:    "12345",
}

func (f *fakeAgeIssuer) Order(claims map[string]any) (ageverification.Offer, error) {
	f.called, f.claims = true, claims
	if f.err != nil {
		return ageverification.Offer{}, f.err
	}
	return fakeOffer, nil
}

type failingPassiveValidator struct{ docWithPortraitValidator }

func (failingPassiveValidator) PassivePassport(_ models.ValidationRequest, _ *cms.CombinedCertPool) (document.Document, error) {
	return document.Document{}, errors.New("passive authentication failed")
}

type failingActiveValidator struct{ docWithPortraitValidator }

func (failingActiveValidator) ActivePassport(_ models.ValidationRequest, _ document.Document) (bool, error) {
	return false, errors.New("active authentication failed")
}

func startAgeVerificationServer(t *testing.T, order *fakeAgeIssuer, face FaceVerificationClient, dateOfBirth time.Time) TokenStorage {
	return startAgeVerificationServerWithValidator(t, order, face, dateOfBirth, docWithPortraitValidator{})
}

func startAgeVerificationServerWithValidator(t *testing.T, order *fakeAgeIssuer, face FaceVerificationClient, dateOfBirth time.Time, validator DocumentValidator) TokenStorage {
	storage := NewInMemoryTokenStorage()
	startTestServerWithState(t, &ServerState{
		tokenStorage:           storage,
		passportCertPool:       &cms.CombinedCertPool{},
		documentValidator:      validator,
		converter:              fakeConverter{passportData: &models.PassportData{DocumentType: "P", DateOfBirth: dateOfBirth}},
		faceVerificationClient: face,
		ageVerification:        order,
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

func TestAgeVerification_OffHasNoRoute(t *testing.T) {
	startTestServer(t, NewInMemoryTokenStorage())
	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
	mustStatus(t, resp, http.StatusNotFound, body)
}

func TestAgeVerification_ReturnsOfferAndUsesSessionOnce(t *testing.T) {
	order := &fakeAgeIssuer{}
	storage := startAgeVerificationServer(t, order, matchingFace(), time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))
	req := ageRequest(t)

	resp, body, offer := postJSON[ageverification.Offer](t, ageVerificationUrl, req)
	mustStatus(t, resp, http.StatusOK, body)
	require.Equal(t, fakeOffer, *offer)
	require.Equal(t, ageverification.AgeClaims(time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC), time.Now()), order.claims)

	_, err := storage.RetrieveToken(req.SessionId)
	require.Error(t, err)
	resp, body, _ = postJSON[map[string]any](t, ageVerificationUrl, req)
	mustStatus(t, resp, http.StatusBadRequest, body)
}

func TestAgeVerification_FailedOrderKeepsTheSession(t *testing.T) {
	order := &fakeAgeIssuer{err: errors.New("issuer down")}
	storage := startAgeVerificationServer(t, order, matchingFace(), time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))
	req := ageRequest(t)

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, req)
	mustStatus(t, resp, http.StatusBadGateway, body)
	_, err := storage.RetrieveToken(req.SessionId)
	require.NoError(t, err, "the app can try again with the same session")
}

func TestAgeVerification_UnderEighteenOrdersFalse(t *testing.T) {
	order := &fakeAgeIssuer{}
	startAgeVerificationServer(t, order, matchingFace(), time.Now().AddDate(-10, 0, 0))

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
	mustStatus(t, resp, http.StatusOK, body)
	require.Equal(t, false, order.claims["age_over_18"])
	require.Len(t, order.claims, 13)
}

func TestAgeVerification_FaceMismatchOrdersNothing(t *testing.T) {
	order := &fakeAgeIssuer{}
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
	order := &fakeAgeIssuer{}
	startAgeVerificationServer(t, order, nil, time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
	mustStatus(t, resp, http.StatusInternalServerError, body)
	require.False(t, order.called)
}

func TestAgeVerification_NoLivenessTransactionOrdersNothing(t *testing.T) {
	order := &fakeAgeIssuer{}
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
			order := &fakeAgeIssuer{}
			startAgeVerificationServerWithValidator(t, order, matchingFace(), time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC), validator)

			resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
			mustStatus(t, resp, http.StatusBadRequest, body)
			require.False(t, order.called)
		})
	}
}
