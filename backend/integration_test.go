package main

import (
	"encoding/json"
	"fmt"
	mrtdDoc "go-passport-issuer/document"
	"go-passport-issuer/models"
	"net/http"
	"testing"
	"time"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/utils"
	"github.com/stretchr/testify/require"
)

const PASSPORT_ISSUE_ENDPOINT = "/api/issue-passport"
const EDL_ISSUE_ENDPOINT = "/api/issue-driving-licence"
const ID_CARD_ISSUE_ENDPOINT = "/api/issue-id-card"
const RESIDENCE_PERMIT_ISSUE_ENDPOINT = "/api/issue-residence-permit"
const TEST_HOST = "http://localhost:8081%s"

// Chip data of a Dutch ID card and of a Dutch residence permit held by a
// Syrian national. The permit carries IR, which also passes as an ID-card code.
var testIdCardData = models.PassportData{DocumentNumber: "X", DocumentType: "I", Nationality: "NLD", Country: "NLD", DateOfExpiry: testDateOfExpiry}
var testResidencePermitData = models.PassportData{DocumentNumber: "X", DocumentType: "IR", Nationality: "SYR", Country: "NLD", DateOfExpiry: testDateOfExpiry}

func TestIssueDocumentSuccessRemovesSessionID(t *testing.T) {
	testCases := []struct {
		name     string
		endpoint string
		data     *models.PassportData
	}{
		{"Passport", PASSPORT_ISSUE_ENDPOINT, nil},
		{"DrivingLicence", EDL_ISSUE_ENDPOINT, nil},
		{"IdCard", ID_CARD_ISSUE_ENDPOINT, &testIdCardData},
		{"ResidencePermit", RESIDENCE_PERMIT_ISSUE_ENDPOINT, &testResidencePermitData},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			storage := NewInMemoryTokenStorage()
			startTestServerWithConverter(t, storage, fakeConverter{passportData: tc.data})

			session, nonce := startValidation(t)
			req := newReq(session, nonce)

			url := fmt.Sprintf(TEST_HOST, tc.endpoint)
			resp, body, _ := postJSON[map[string]any](t, url, req)
			mustStatus(t, resp, http.StatusOK, body)

			got, err := storage.RetrieveToken(session)
			require.Error(t, err)     // removed
			require.Equal(t, "", got) // no token left
		})
	}
}

// failingRemoveStorage delegates to an in-memory store for everything except
// RemoveToken, which always fails. It simulates the session-token cleanup failing
// while the handler is producing a success response.
type failingRemoveStorage struct {
	*InMemoryTokenStorage
}

func (s failingRemoveStorage) RemoveToken(sessionId string) error {
	return fmt.Errorf("forced removal failure for %s", sessionId)
}

// TestTokenRemovalFailureKeepsResponseValid ensures that the session-token cleanup
// (now performed before the response is written, see issue #131) is best-effort: a
// RemoveToken failure is only logged and must not corrupt the response, which must
// remain a single valid 200 JSON body.
func TestTokenRemovalFailureKeepsResponseValid(t *testing.T) {
	testCases := []struct {
		name     string
		endpoint string
	}{
		{"Passport", PASSPORT_ISSUE_ENDPOINT},
		{"DrivingLicence", EDL_ISSUE_ENDPOINT},
		{"VerifyPassport", "/api/verify-passport"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			storage := failingRemoveStorage{NewInMemoryTokenStorage()}
			startTestServer(t, storage)

			session, nonce := startValidation(t)
			req := newReq(session, nonce)

			url := fmt.Sprintf(TEST_HOST, tc.endpoint)
			resp, body, _ := postJSON[map[string]any](t, url, req)

			// Cleanup failure must not change the status code.
			mustStatus(t, resp, http.StatusOK, body)

			// Body must remain a single, valid JSON object — no appended error bytes.
			require.Truef(t, json.Valid(body), "response body is not valid JSON: %s", body)
			var decoded map[string]any
			require.NoErrorf(t, json.Unmarshal(body, &decoded), "body: %s", body)
		})
	}
}

// TestIssueWrongDocumentTypeIsRefused ensures that each endpoint only issues
// its own credential: a residence permit is never issued as an ID card, or the
// other way round.
func TestIssueWrongDocumentTypeIsRefused(t *testing.T) {
	testCases := []struct {
		name     string
		endpoint string
		data     models.PassportData
	}{
		{"ResidencePermitAsIdCard", ID_CARD_ISSUE_ENDPOINT, testResidencePermitData},
		{"IdCardAsResidencePermit", RESIDENCE_PERMIT_ISSUE_ENDPOINT, testIdCardData},
		{"IdCardAsPassport", PASSPORT_ISSUE_ENDPOINT, testIdCardData},
		{"ResidencePermitAsPassport", PASSPORT_ISSUE_ENDPOINT, testResidencePermitData},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			storage := NewInMemoryTokenStorage()
			startTestServerWithConverter(t, storage, fakeConverter{passportData: &tc.data})

			session, nonce := startValidation(t)
			req := newReq(session, nonce)

			url := fmt.Sprintf(TEST_HOST, tc.endpoint)
			resp, body, _ := postJSON[map[string]any](t, url, req)
			mustStatus(t, resp, http.StatusBadRequest, body)
			require.Equal(t, ErrorWrongDocumentType, string(body))
		})
	}
}

// TestIssueExpiredDocumentIsRefused ensures that no credential is issued for a
// document whose date of expiry has passed.
func TestIssueExpiredDocumentIsRefused(t *testing.T) {
	expired := time.Now().AddDate(0, 0, -2)
	expire := func(d models.PassportData) models.PassportData {
		d.DateOfExpiry = expired
		return d
	}
	testCases := []struct {
		name     string
		endpoint string
		data     models.PassportData
	}{
		{"Passport", PASSPORT_ISSUE_ENDPOINT, models.PassportData{DocumentNumber: "X", DocumentType: "P", Nationality: "NLD", Country: "NLD", DateOfExpiry: expired}},
		{"IdCard", ID_CARD_ISSUE_ENDPOINT, expire(testIdCardData)},
		{"ResidencePermit", RESIDENCE_PERMIT_ISSUE_ENDPOINT, expire(testResidencePermitData)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			storage := NewInMemoryTokenStorage()
			startTestServerWithConverter(t, storage, fakeConverter{passportData: &tc.data})

			session, nonce := startValidation(t)
			req := newReq(session, nonce)

			url := fmt.Sprintf(TEST_HOST, tc.endpoint)
			resp, body, _ := postJSON[map[string]any](t, url, req)
			mustStatus(t, resp, http.StatusBadRequest, body)
			require.Equal(t, ErrorDocumentExpired, string(body))
		})
	}
}

func TestIssueDocumentFailBadNonce(t *testing.T) {
	testCases := []struct {
		name     string
		endpoint string
	}{
		{"Passport", PASSPORT_ISSUE_ENDPOINT},
		{"DrivingLicence", EDL_ISSUE_ENDPOINT},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			storage := NewInMemoryTokenStorage()
			startTestServer(t, storage)

			session := GenerateSessionId()
			nonce, err := GenerateNonce(8)
			require.NoError(t, err)
			require.NoError(t, storage.StoreToken(session, nonce))

			req := newReq(session, "bad-nonce")
			url := fmt.Sprintf(TEST_HOST, tc.endpoint)
			resp, body, _ := postJSON[map[string]any](t, url, req)
			mustStatus(t, resp, http.StatusBadRequest, body)
		})
	}
}
func TestIssueDocumentFailSessionReuse(t *testing.T) {
	testCases := []struct {
		name     string
		endpoint string
	}{
		{"Passport", PASSPORT_ISSUE_ENDPOINT},
		{"DrivingLicence", EDL_ISSUE_ENDPOINT},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			storage := NewInMemoryTokenStorage()
			startTestServer(t, storage)

			session, nonce := startValidation(t)
			req := newReq(session, nonce)

			url := fmt.Sprintf(TEST_HOST, tc.endpoint)
			resp1, body1, _ := postJSON[map[string]any](t, url, req)
			mustStatus(t, resp1, http.StatusOK, body1)

			resp2, body2, _ := postJSON[map[string]any](t, url, req)
			mustStatus(t, resp2, http.StatusBadRequest, body2)
		})
	}
}
func TestIssueDocumentSuccess(t *testing.T) {
	testCases := []struct {
		name     string
		endpoint string
	}{
		{"Passport", PASSPORT_ISSUE_ENDPOINT},
		{"DrivingLicence", EDL_ISSUE_ENDPOINT},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			storage := NewInMemoryTokenStorage()
			startTestServer(t, storage)

			session, nonce := startValidation(t)
			req := newReq(session, nonce)

			url := fmt.Sprintf(TEST_HOST, tc.endpoint)
			resp, body, _ := postJSON[map[string]any](t, url, req)
			require.Equal(t, 200, resp.StatusCode, body)
			mustStatus(t, resp, http.StatusOK, body)
		})
	}
}

func TestPassportPassiveAuthFailNoDataGroups(t *testing.T) {
	pool, err := cms.DefaultMasterList()
	require.NoError(t, err)

	req := newReq(testSessionId, "n")
	_, err = DocumentValidatorImpl{}.PassivePassport(req, pool)
	require.Errorf(t, err, "no data groups found in passport data")
}

func TestPassportPassiveAuthFailNoEFSOD(t *testing.T) {
	pool, err := cms.DefaultMasterList()
	require.NoError(t, err)

	req := newReq(testSessionId, "n", withDG("DG1", "00"))
	req.EFSOD = "" // simulate missing
	_, err = DocumentValidatorImpl{}.PassivePassport(req, pool)
	require.Errorf(t, err, "EF_SOD is missing in passport data")
}

func TestPassportPassiveAuthFailUnsupportedDG(t *testing.T) {
	pool, err := cms.DefaultMasterList()
	require.NoError(t, err)

	req := newReq(testSessionId, "n",
		withDG("DG99", "00"),
		withEFSOD(readBinToHex(t, "test-data/EF_SOD.bin")),
	)
	_, err = DocumentValidatorImpl{}.PassivePassport(req, pool)
	require.Errorf(t, err, "unsupported data group: DG99")
}

func TestPassportPassiveAuthFailBadSOD(t *testing.T) {
	certPool, err := cms.DefaultMasterList()
	require.NoError(t, err)

	req := newReq(testSessionId, testNonce, withDG("DG1", "00"), withEFSOD("00")) // bad SOD
	_, err = DocumentValidatorImpl{}.PassivePassport(req, certPool)
	require.Errorf(t, err, "failed to create SOD")
}

func TestPassportPassiveAuthFailBadDG(t *testing.T) {
	cscaCertPool, err := cms.DefaultMasterList()
	require.NoError(t, err)

	req := newReq(testSessionId, testNonce,
		withDG("DG1", "12"), // bad DG1
		withEFSOD(readBinToHex(t, "test-data/EF_SOD.bin")),
	)
	_, err = DocumentValidatorImpl{}.PassivePassport(req, cscaCertPool)
	require.ErrorContains(t, err, "failed to create DG1")

}

func TestPassportActiveAuthFailBadSig(t *testing.T) {
	req := newReq(testSessionId, testNonce,
		withDG("DG1", readBinToHex(t, "test-data/EF_DG1.bin")),
		withDG("DG15", readBinToHex(t, "test-data/EF_DG15.bin")),
		withEFSOD(readBinToHex(t, "test-data/EF_SOD.bin")),
		withSig("00"), // bad signature
	)

	var doc document.Document
	var err error
	doc.Mf.Lds1.Dg1, err = document.NewDG1(utils.HexToBytes(req.DataGroups["DG1"]))
	require.NoError(t, err)
	doc.Mf.Lds1.Dg15, err = document.NewDG15(utils.HexToBytes(req.DataGroups["DG15"]))
	require.NoError(t, err)

	_, err = DocumentValidatorImpl{}.ActivePassport(req, doc)
	require.ErrorContains(t, err, "failed to validate active authentication signature")
}

func TestPassportActiveAuthSkipNoDG15(t *testing.T) {
	req := newReq(testSessionId, testNonce,
		withDG("DG1", readBinToHex(t, "test-data/EF_DG1.bin")),
		withEFSOD(readBinToHex(t, "test-data/EF_SOD.bin")),
		withSig("00"),
	)

	var doc document.Document
	var err error
	doc.Mf.Lds1.Dg1, err = document.NewDG1(utils.HexToBytes(req.DataGroups["DG1"]))
	require.NoError(t, err)

	skipped, err := DocumentValidatorImpl{}.ActivePassport(req, doc)
	require.NoError(t, err)
	require.False(t, skipped)
}

func TestPassportActiveAuthRequiredWhenDG15Present(t *testing.T) {
	// The chip advertises an AA key (DG15 present) but the request omits the
	// signature: Active Authentication is mandatory when supported, so this must
	// be rejected rather than issued with activeAuthentication = "No".
	req := newReq(testSessionId, testNonce,
		withDG("DG1", readBinToHex(t, "test-data/EF_DG1.bin")),
		withDG("DG15", readBinToHex(t, "test-data/EF_DG15.bin")),
		withEFSOD(readBinToHex(t, "test-data/EF_SOD.bin")),
	)

	var doc document.Document
	var err error
	doc.Mf.Lds1.Dg1, err = document.NewDG1(utils.HexToBytes(req.DataGroups["DG1"]))
	require.NoError(t, err)
	doc.Mf.Lds1.Dg15, err = document.NewDG15(utils.HexToBytes(req.DataGroups["DG15"]))
	require.NoError(t, err)

	authentic, err := DocumentValidatorImpl{}.ActivePassport(req, doc)
	require.ErrorIs(t, err, mrtdDoc.ErrActiveAuthRequired)
	require.False(t, authentic)
}

func TestPassportVerifySuccessRemovesSession(t *testing.T) {
	storage := NewInMemoryTokenStorage()
	startTestServer(t, storage)

	session, nonce := startValidation(t)
	req := newReq(session, nonce)

	resp, body, _ := postJSON[map[string]any](t, "http://localhost:8081/api/verify-passport", req)
	mustStatus(t, resp, http.StatusOK, body)

	got, err := storage.RetrieveToken(session)
	require.Error(t, err)
	require.Equal(t, "", got)
}

func TestPassportVerifyFailBadNonce(t *testing.T) {
	storage := NewInMemoryTokenStorage()
	startTestServer(t, storage)

	session := GenerateSessionId()
	nonce, err := GenerateNonce(8)
	require.NoError(t, err)
	require.NoError(t, storage.StoreToken(session, nonce))

	req := newReq(session, "bad-nonce")
	resp, body, _ := postJSON[map[string]any](t, "http://localhost:8081/api/verify-passport", req)
	mustStatus(t, resp, http.StatusBadRequest, body)
}

func TestPassportVerifyFailSessionReuse(t *testing.T) {
	storage := NewInMemoryTokenStorage()
	startTestServer(t, storage)

	session, nonce := startValidation(t)
	req := newReq(session, nonce)

	resp1, body1, _ := postJSON[map[string]any](t, "http://localhost:8081/api/verify-passport", req)
	mustStatus(t, resp1, http.StatusOK, body1)

	resp2, body2, _ := postJSON[map[string]any](t, "http://localhost:8081/api/verify-passport", req)
	mustStatus(t, resp2, http.StatusBadRequest, body2)
}
