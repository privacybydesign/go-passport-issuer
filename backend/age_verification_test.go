package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go-passport-issuer/ageverification"
	"go-passport-issuer/ageverification/agetest"
	"go-passport-issuer/document/edl"
	"go-passport-issuer/images"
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

// The face check of a driving licence needs its DG6 portrait.
type edlWithPortraitParser struct{}

func (edlWithPortraitParser) ParseEDLDocument(map[string]string, string) (*edl.DrivingLicenceDocument, error) {
	return &edl.DrivingLicenceDocument{Dg6: &edl.DG6{ImageContainer: images.ImageContainer{ImageData: []byte{1, 2, 3}}}}, nil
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
		payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(r.FormValue("request"), ".")[1])
		var body struct {
			Credentials []struct {
				Data map[string]any `json:"data"`
			} `json:"credentials"`
		}
		_ = json.Unmarshal(payload, &body)
		o.claims = body.Credentials[0].Data
		_, _ = w.Write([]byte(`{"credential_offer":{"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"abc"}}},"tx_code":"12345"}`))
	}))
	t.Cleanup(o.Close)
	return o
}

type failingPassiveValidator struct{ docWithPortraitValidator }

func (failingPassiveValidator) PassivePassport(_ models.ValidationRequest, _ *cms.CombinedCertPool) (document.Document, error) {
	return document.Document{}, errors.New("passive authentication failed")
}

type failingActiveValidator struct{ docWithPortraitValidator }

func (failingActiveValidator) ActivePassport(_ models.ValidationRequest, _ document.Document) (bool, error) {
	return false, errors.New("active authentication failed")
}

func startAgeVerificationServer(t *testing.T, order *orderServer, face FaceVerificationClient, dateOfBirth time.Time) TokenStorage {
	return startAgeVerificationServerWithValidator(t, order, face, dateOfBirth, docWithPortraitValidator{})
}

func startAgeVerificationServerWithValidator(t *testing.T, order *orderServer, face FaceVerificationClient, dateOfBirth time.Time, validator DocumentValidator) TokenStorage {
	return startAgeVerificationServerFor(t, order, face, validator, models.PassportData{DocumentType: "P", DateOfBirth: dateOfBirth})
}

func startAgeVerificationServerFor(t *testing.T, order *orderServer, face FaceVerificationClient, validator DocumentValidator, document models.PassportData) TokenStorage {
	keyPath, chainPath := agetest.SigningFiles(t)
	ageVerification := &ageverification.Config{
		OrderUrl:                  order.URL,
		CredentialConfigurationId: "eu.europa.ec.eudi.age_verification_mdoc",
		SigningKeyPath:            keyPath,
		CertificateChainPath:      chainPath,
	}
	require.NoError(t, ageVerification.Load())
	storage := NewInMemoryTokenStorage()
	startTestServerWithState(t, &ServerState{
		tokenStorage:           storage,
		passportCertPool:       &cms.CombinedCertPool{},
		documentValidator:      validator,
		converter:              fakeConverter{passportData: &document},
		drivingLicenceParser:   edlWithPortraitParser{},
		faceVerificationClient: face,
		ageVerification:        ageVerification,
		jwtCreators: AllJwtCreators{
			Passport:        fakeJwtCreator{jwt: "test-jwt"},
			IdCard:          fakeJwtCreator{jwt: "test-jwt"},
			ResidencePermit: fakeJwtCreator{jwt: "test-jwt"},
			DrivingLicence:  fakeJwtCreator{jwt: "test-jwt"},
		},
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
	require.True(t, strings.HasPrefix(offer.AvUri, "av-vci://?credential_offer="))
	require.True(t, strings.HasPrefix(offer.OpenIdUri, "openid-credential-offer://?credential_offer="))
	require.Equal(t, "12345", offer.TxCode)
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

func TestAgeVerification_FailedChipCheckOrdersNothing(t *testing.T) {
	for name, validator := range map[string]DocumentValidator{"PA": failingPassiveValidator{}, "AA": failingActiveValidator{}} {
		t.Run(name, func(t *testing.T) {
			order := startOrderServer(t)
			startAgeVerificationServerWithValidator(t, order, matchingFace(), time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC), validator)

			resp, body, _ := postJSON[map[string]any](t, ageVerificationUrl, ageRequest(t))
			mustStatus(t, resp, http.StatusBadRequest, body)
			require.False(t, order.called)
		})
	}
}

const issuePassportUrl = "http://localhost:8081/api/issue-passport"

func passportWithAgeRequest(t *testing.T) models.ValidationRequest {
	req := ageRequest(t)
	req.AgeVerification = true
	return req
}

func TestIssueDocument_WithAgeVerificationAlsoReturnsOffer(t *testing.T) {
	adult := time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)
	for endpoint, document := range map[string]models.PassportData{
		"issue-passport":         {DocumentType: "P", DateOfBirth: adult},
		"issue-id-card":          {DocumentType: "I", Nationality: "NLD", Country: "NLD", DateOfBirth: adult},
		"issue-residence-permit": {DocumentType: "RP", Nationality: "USA", Country: "NLD", DateOfBirth: adult},
		"issue-driving-licence":  {},
	} {
		t.Run(endpoint, func(t *testing.T) {
			order := startOrderServer(t)
			startAgeVerificationServerFor(t, order, matchingFace(), docWithPortraitValidator{}, document)

			resp, body, issued := postJSON[IssuanceResponse](t, "http://localhost:8081/api/"+endpoint, passportWithAgeRequest(t))
			mustStatus(t, resp, http.StatusOK, body)
			require.Equal(t, "test-jwt", issued.Jwt)
			require.NotNil(t, issued.AgeVerification)
			require.True(t, strings.HasPrefix(issued.AgeVerification.OpenIdUri, "openid-credential-offer://?credential_offer="))
			require.Equal(t, "12345", issued.AgeVerification.TxCode)
			require.True(t, order.called)
		})
	}
}

func TestIssuePassport_WithoutAgeVerificationOrdersNothing(t *testing.T) {
	order := startOrderServer(t)
	startAgeVerificationServer(t, order, matchingFace(), time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))

	resp, body, issued := postJSON[IssuanceResponse](t, issuePassportUrl, ageRequest(t))
	mustStatus(t, resp, http.StatusOK, body)
	require.Equal(t, "test-jwt", issued.Jwt)
	require.Nil(t, issued.AgeVerification)
	require.False(t, order.called)
}

func TestIssuePassport_AgeVerificationOffIsRefused(t *testing.T) {
	startTestServer(t, NewInMemoryTokenStorage())

	resp, body, _ := postJSON[map[string]any](t, issuePassportUrl, passportWithAgeRequest(t))
	mustStatus(t, resp, http.StatusBadRequest, body)
}

func TestIssuePassport_AgeVerificationWithoutFaceVerificationIsRefused(t *testing.T) {
	order := startOrderServer(t)
	startAgeVerificationServer(t, order, nil, time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))

	resp, body, _ := postJSON[map[string]any](t, issuePassportUrl, passportWithAgeRequest(t))
	mustStatus(t, resp, http.StatusInternalServerError, body)
	require.False(t, order.called)
}

func TestIssuePassport_AgeVerificationFaceMismatchOrdersNothing(t *testing.T) {
	order := startOrderServer(t)
	face := &fakeFaceClient{
		livenessResp: &LivenessStatus{Confirmed: true},
		matchResp:    &FaceMatchResponse{Matched: false, Similarity: 0.2},
	}
	startAgeVerificationServer(t, order, face, time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC))

	resp, body, _ := postJSON[map[string]any](t, issuePassportUrl, passportWithAgeRequest(t))
	mustStatus(t, resp, http.StatusBadRequest, body)
	require.False(t, order.called)
}
