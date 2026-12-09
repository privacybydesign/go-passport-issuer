package openid4vci

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/gorilla/mux"
	"github.com/privacybydesign/irmago/eudi/metadata"
	"github.com/privacybydesign/irmago/eudi/oauth2"
)

type Config struct {
	IssuerUrl string `json:"issuer_url"`
	BatchSize uint   `json:"batch_size"`
	// Kept in config because AV Annex A still marks the AP metadata as TBD.
	// For mso_mdoc, credential_signing_alg_values_supported holds COSE ids (-7 = ES256).
	CredentialConfigurations map[string]metadata.CredentialConfiguration `json:"credential_configurations"`
}

// issuer is the Credential Issuer Identifier. Offers and metadata must use the
// exact same string, since wallets compare them without normalising.
func (cfg Config) issuer() string { return strings.TrimRight(cfg.IssuerUrl, "/") }

const (
	tokenPath      = "/openid4vci/token"
	authorizePath  = "/openid4vci/authorize"
	noncePath      = "/openid4vci/nonce"
	credentialPath = "/openid4vci/credential"
)

// RegisterRoutes adds the OpenID4VCI endpoints. The credential endpoint is only
// added with a minter, so an issuer that cannot mint does not accept requests.
func RegisterRoutes(router *mux.Router, cfg Config, store Storage, minter Minter) {
	base := cfg.issuer()

	issuer := metadata.CredentialIssuerMetadata{
		CredentialIssuer:                  base,
		CredentialEndpoint:                base + credentialPath,
		NonceEndpoint:                     base + noncePath,
		CredentialConfigurationsSupported: cfg.CredentialConfigurations,
	}
	// Wallets reject a batch_size of 1 or less, so a batch of one is advertised as no batch.
	if cfg.BatchSize > 1 {
		issuer.BatchCredentialIssuance = &metadata.BatchCredentialIssuance{BatchSize: cfg.BatchSize}
	}

	scopes := []string{}
	for _, c := range cfg.CredentialConfigurations {
		if c.Scope != nil {
			scopes = append(scopes, *c.Scope)
		}
	}
	slices.Sort(scopes)

	authServer := struct {
		oauth2.AuthorizationServerMetadata
		// The token endpoint takes a pre-authorized code without client_id, as irmago's wallet sends it.
		PreAuthorizedGrantAnonymousAccessSupported bool `json:"pre-authorized_grant_anonymous_access_supported"`
	}{oauth2.AuthorizationServerMetadata{
		Issuer:                        base,
		AuthorizationEndpoint:         base + authorizePath,
		TokenEndpoint:                 base + tokenPath,
		ScopesSupported:               scopes,
		ResponseTypesSupported:        []string{"code"},
		GrantTypesSupported:           []string{oauth2.GrantTypeAuthorizationCode, oauth2.GrantTypePreAuthorizedCode},
		CodeChallengeMethodsSupported: []string{"S256"},
	}, true}

	router.HandleFunc("/.well-known/openid-credential-issuer", serveJson(issuer)).Methods(http.MethodGet)
	router.HandleFunc("/.well-known/oauth-authorization-server", serveJson(authServer)).Methods(http.MethodGet)
	router.HandleFunc(tokenPath, handleToken(store)).Methods(http.MethodPost)
	router.HandleFunc(noncePath, handleNonce(store)).Methods(http.MethodPost)
	if minter != nil {
		router.HandleFunc(credentialPath, handleCredential(base, cfg, store, minter)).Methods(http.MethodPost)
	}
}

func serveJson(v any) http.HandlerFunc {
	body, err := json.Marshal(v)
	return func(w http.ResponseWriter, _ *http.Request) {
		if err != nil {
			slog.Error("failed to marshal openid4vci metadata", "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}
