package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

type orderServer struct {
	*httptest.Server
	claims map[string]any
	called bool
}

func startOrderServer(t *testing.T) *orderServer {
	o := &orderServer{}
	o.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.called = true
		var body struct {
			Claims map[string]any `json:"claims"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		o.claims = body.Claims
		_, _ = w.Write([]byte(`{"openid_credential_offer_uri":"openid-credential-offer://?x","av_vci_uri":"av-vci://?x"}`))
	}))
	t.Cleanup(o.Close)
	return o
}

func startAgeVerificationServer(t *testing.T, order *orderServer, face FaceVerificationClient, dateOfBirth time.Time) TokenStorage {
	storage := NewInMemoryTokenStorage()
	startTestServerWithState(t, &ServerState{
		tokenStorage:           storage,
		passportCertPool:       &cms.CombinedCertPool{},
		documentValidator:      docWithPortraitValidator{},
		converter:              fakeConverter{passportData: &models.PassportData{DocumentType: "P", DateOfBirth: dateOfBirth}},
		faceVerificationClient: face,
		ageVerification:        &ageverification.Config{OrderUrl: order.URL, OrderToken: "secret", CredentialConfigurationId: "proof_of_age"},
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
	order := startOrderServer(t)
	storage := startAgeVerificationServer(t, order, matchingFace(), time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))
	req := ageRequest(t)

	resp, body, offer := postJSON[ageverification.Offer](t, ageVerificationUrl, req)
	mustStatus(t, resp, http.StatusOK, body)
	require.Equal(t, "av-vci://?x", offer.AvUri)
	require.Equal(t, map[string]any{"age_over_18": true}, order.claims)

	_, err := storage.RetrieveToken(req.SessionId)
	require.Error(t, err)
	resp, body, _ = postJSON[map[string]any](t, ageVerificationUrl, req)
	mustStatus(t, resp, http.StatusBadRequest, body)
}

func TestAgeVerification_UnderEighteenOrdersFalse(t *testing.T) {
	order := startOrderServer(t)
	startAgeVerificationServer(t, order, matchingFace(), time.Now().AddDate(-10, 0, 0))

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
	mustStatus(t, resp, http.StatusOK, body)
	require.Equal(t, map[string]any{"age_over_18": false}, order.claims)
}

func TestAgeVerification_FaceMismatchOrdersNothing(t *testing.T) {
	order := startOrderServer(t)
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
	order := startOrderServer(t)
	startAgeVerificationServer(t, order, nil, time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
	mustStatus(t, resp, http.StatusInternalServerError, body)
	require.False(t, order.called)
}

func TestAgeVerification_NoLivenessTransactionOrdersNothing(t *testing.T) {
	order := startOrderServer(t)
	startAgeVerificationServer(t, order, matchingFace(), time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))
	req := ageRequest(t)
	req.LivenessTransactionId = ""

	resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, req)
	mustStatus(t, resp, http.StatusBadRequest, body)
	require.False(t, order.called)
}
