package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"go-passport-issuer/ageverification"
	"go-passport-issuer/euissuer"
	"go-passport-issuer/logging"
	"go-passport-issuer/redis"
	"io"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/gmrtd/gmrtd/cms"
)

//go:generate swag init --parseDependency --parseInternal -o docs

// @title Go Passport Issuer API
// @version 1.0
// @description API for verifying and issuing digital credentials from travel documents (passports, ID cards, and driving licences).
// @description This service validates MRTD (Machine Readable Travel Documents) and Electronic Driving Licences (EDL), then issues privacy-preserving credentials through the IRMA framework.

// @contact.name Privacy by Design Foundation

// @license.name Apache 2.0
// @license.url https://www.apache.org/licenses/LICENSE-2.0

// @BasePath /api

type Config struct {
	ServerConfig            ServerConfig              `json:"server_config"`
	IrmaServerUrl           string                    `json:"irma_server_url"`
	IssuerId                string                    `json:"issuer_id"`
	JwtPrivateKeyPath       string                    `json:"jwt_private_key_path"`
	SdJwtBatchSize          uint                      `json:"sd_jwt_batch_size"`
	DrivingLicenceCertPaths []string                  `json:"driving_licence_cert_paths"`
	Credentials             AllCredentialConfigs      `json:"credentials"`
	StorageType             string                    `json:"storage_type"`
	RedisConfig             redis.RedisConfig         `json:"redis_config"`
	RedisSentinelConfig     redis.RedisSentinelConfig `json:"redis_sentinel_config"`
	LogLevel                string                    `json:"log_level"`
	RegulaFaceApiUrl        string                    `json:"regula_face_api_url,omitempty"`
	// Similarity threshold (0-1) above which the live face is considered a match
	// for the document portrait. Defaults to DefaultFaceMatchThreshold when unset.
	RegulaFaceMatchThreshold float64 `json:"regula_face_match_threshold,omitempty"`
	// Browser-reachable origin of the Regula Face API, served to the /capture
	// liveness page and announced to the app in /api/start-validation. Distinct
	// from RegulaFaceApiUrl, which the backend uses over the internal network
	// and which a browser generally cannot resolve.
	RegulaFaceApiPublicUrl string `json:"regula_face_api_public_url,omitempty"`
	// Whether face verification applies in this environment. Enabled is
	// fail-closed: issuance without a matching liveness transaction is
	// rejected. When absent, derived from RegulaFaceApiUrl (set → enabled) so
	// old configs keep their exact behaviour. See
	// resolveFaceVerificationEnabled.
	FaceVerificationEnabled *bool                   `json:"face_verification_enabled,omitempty"`
	AgeVerification         *ageverification.Config `json:"age_verification,omitempty"`
	EuIssuer                *euissuer.Config        `json:"eu_issuer,omitempty"`
}

type CredentialConfig struct {
	FullCredential string `json:"full_credential"`
}

type AllCredentialConfigs struct {
	Passport        CredentialConfig `json:"passport"`
	DrivingLicence  CredentialConfig `json:"driving_licence"`
	IdCard          CredentialConfig `json:"id_card"`
	ResidencePermit CredentialConfig `json:"residence_permit"`
}

type AllJwtCreators struct {
	Passport        JwtCreator
	DrivingLicence  JwtCreator
	IdCard          JwtCreator
	ResidencePermit JwtCreator
}

func main() {
	configPath := flag.String("config", "", "Path for the config.json to use")
	flag.Parse()

	if *configPath == "" {
		slog.Error("please provide a config path using the --config flag")
		os.Exit(1)
	}

	config, err := readConfigFile(*configPath)
	if err != nil {
		slog.Error("failed to read config file", "error", err)
		os.Exit(1)
	}

	// Initialize logger with the configured level, fallback to "info" if not set
	logLevel := config.LogLevel
	if logLevel == "" {
		logLevel = "info"
	}
	logging.InitLogger(logLevel)

	slog.Info("using config", "path", *configPath)
	slog.Info("hosting on", "host", config.ServerConfig.Host, "port", config.ServerConfig.Port)

	passportJwtCreator, err := NewIrmaJwtCreator(
		config.JwtPrivateKeyPath,
		config.IssuerId,
		config.Credentials.Passport.FullCredential,
		config.SdJwtBatchSize,
	)
	if err != nil {
		slog.Error("failed to instantiate passport jwt creator", "error", err)
		os.Exit(1)
	}

	idCardJwtCreator, err := NewIrmaJwtCreator(
		config.JwtPrivateKeyPath,
		config.IssuerId,
		config.Credentials.IdCard.FullCredential,
		config.SdJwtBatchSize,
	)
	if err != nil {
		slog.Error("failed to instantiate id-card jwt creator", "error", err)
		os.Exit(1)
	}

	residencePermitJwtCreator, err := NewIrmaJwtCreator(
		config.JwtPrivateKeyPath,
		config.IssuerId,
		config.Credentials.ResidencePermit.FullCredential,
		config.SdJwtBatchSize,
	)
	if err != nil {
		slog.Error("failed to instantiate residence permit jwt creator", "error", err)
		os.Exit(1)
	}

	edlJwtCreator, err := NewIrmaJwtCreator(
		config.JwtPrivateKeyPath,
		config.IssuerId,
		config.Credentials.DrivingLicence.FullCredential,
		config.SdJwtBatchSize,
	)
	if err != nil {
		slog.Error("failed to instantiate edl jwt creator", "error", err)
		os.Exit(1)
	}

	jwtCreators := AllJwtCreators{
		Passport:        passportJwtCreator,
		DrivingLicence:  edlJwtCreator,
		IdCard:          idCardJwtCreator,
		ResidencePermit: residencePermitJwtCreator,
	}

	tokenStorage, err := createTokenStorage(&config)
	if err != nil {
		slog.Error("failed to instantiate token storage", "error", err)
		os.Exit(1)
	}

	passportCertPool, err := cms.DefaultMasterList()
	if err != nil {
		slog.Error("CscaCertPool error", "error", err)
		os.Exit(1)
	}
	// Load here all existing generations of driving licence certs
	drivingLicenceCertPool, err := loadDrivingLicenceCertPool(config.DrivingLicenceCertPaths)
	if err != nil {
		slog.Error("Failed to load driving license cert", "error", err)
		os.Exit(1)
	}

	faceVerification, err := resolveFaceVerificationEnabled(&config)
	if err != nil {
		slog.Error("invalid face verification configuration", "error", err)
		os.Exit(1)
	}

	var faceVerificationClient FaceVerificationClient
	if faceVerification {
		slog.Info("Initializing Regula Face API client",
			"url", config.RegulaFaceApiUrl,
			"match_threshold", config.RegulaFaceMatchThreshold)
		faceVerificationClient = NewRegulaFaceClient(config.RegulaFaceApiUrl, config.RegulaFaceMatchThreshold)
		if err := faceVerificationClient.HealthCheck(); err != nil {
			slog.Warn("Regula Face API health check failed, service may not be available", "error", err)
		}
	} else {
		slog.Info("Face verification disabled")
	}

	credentialIssuer, ageVerification, err := setupAgeVerification(config, faceVerification, os.Getenv("AGE_VERIFICATION_ENABLED"))
	switch {
	case err != nil:
		slog.Error("age verification is off: it could not be set up", "error", err)
	case ageVerification != nil:
		slog.Info("Age verification enabled")
	case config.AgeVerification != nil:
		slog.Info("Age verification disabled")
	}

	serverState := ServerState{
		irmaServerURL:          config.IrmaServerUrl,
		jwtCreators:            jwtCreators,
		tokenStorage:           tokenStorage,
		passportCertPool:       passportCertPool,
		drivingLicenceCertPool: &drivingLicenceCertPool,
		documentValidator:      DocumentValidatorImpl{},
		converter:              IssuanceRequestConverterImpl{},
		drivingLicenceParser:   DrivingLicenceParserImpl{},
		faceVerificationClient: faceVerificationClient,
		regulaFaceApiPublicUrl: config.RegulaFaceApiPublicUrl,
		credentialIssuer:       credentialIssuer,
		ageVerification:        ageVerification,
	}

	server, err := NewServer(&serverState, config.ServerConfig)
	if err != nil {
		slog.Error("failed to create server", "error", err)
		os.Exit(1)
	}

	err = server.ListenAndServe()
	if err != nil {
		slog.Error("failed to listen and serve", "error", err)
		os.Exit(1)
	}
}

func readConfigFile(path string) (Config, error) {
	configBytes, err := os.ReadFile(path)

	if err != nil {
		return Config{}, err
	}

	return parseConfig(configBytes)
}

// parseConfig decodes and checks config.json. A key the issuer doesn't know is
// an error instead of being ignored, so an entry at the wrong level (such as a
// credential next to "credentials" instead of inside it) stops startup. Every
// credential must also have a full credential ID: without one the issuer
// would start fine and only fail at the very end of a user's issuance, when
// the IRMA server rejects the empty ID.
func parseConfig(data []byte) (Config, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var config Config
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("invalid config: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("invalid config: unexpected data after the config object")
	}

	if err := config.Credentials.validate(); err != nil {
		return Config{}, fmt.Errorf("invalid config: %w", err)
	}

	return config, nil
}

// setupAgeVerification returns the issuer and settings for age verification, or
// nothing when it is not configured or switched off. The switch is
// AGE_VERIFICATION_ENABLED, set per environment in the ops repo; unset means on. An error leaves only age verification off:
// the other documents do not depend on it.
func setupAgeVerification(config Config, faceVerification bool, enabled string) (CredentialIssuer, *ageverification.Config, error) {
	if config.AgeVerification == nil {
		return nil, nil, nil
	}
	if enabled != "" {
		on, err := strconv.ParseBool(enabled)
		if err != nil {
			return nil, nil, fmt.Errorf("AGE_VERIFICATION_ENABLED must be true or false: %w", err)
		}
		if !on {
			return nil, nil, nil
		}
	}
	if err := config.AgeVerification.Validate(); err != nil {
		return nil, nil, err
	}
	if !faceVerification {
		return nil, nil, errors.New("age verification needs face verification")
	}
	if config.EuIssuer == nil {
		return nil, nil, errors.New("age_verification needs an issuer: eu_issuer")
	}
	if err := config.EuIssuer.Validate(); err != nil {
		return nil, nil, err
	}
	issuer, err := euissuer.New(*config.EuIssuer)
	if err != nil {
		return nil, nil, err
	}
	return issuer, config.AgeVerification, nil
}

// validate checks that every credential has an ID of the form
// scheme.issuer.credential, the form the IRMA server requires.
func (c AllCredentialConfigs) validate() error {
	credentials := []struct {
		key    string
		config CredentialConfig
	}{
		{"passport", c.Passport},
		{"driving_licence", c.DrivingLicence},
		{"id_card", c.IdCard},
		{"residence_permit", c.ResidencePermit},
	}

	for _, cred := range credentials {
		id := cred.config.FullCredential
		parts := strings.Split(id, ".")
		if len(parts) != 3 || slices.Contains(parts, "") {
			return fmt.Errorf(
				"credentials.%s.full_credential must be a credential ID like scheme.issuer.credential, got %q",
				cred.key, id,
			)
		}
	}

	return nil
}

func createTokenStorage(config *Config) (TokenStorage, error) {
	if config.StorageType == "redis" {
		slog.Info("Using redis token storage")
		client, err := redis.NewRedisClient(&config.RedisConfig)
		if err != nil {
			return nil, err
		}
		return NewRedisTokenStorage(client, config.RedisConfig.Namespace), nil
	}
	if config.StorageType == "redis_sentinel" {
		slog.Info("Using redis sentinal storage")
		client, err := redis.NewRedisSentinelClient(&config.RedisSentinelConfig)
		if err != nil {
			return nil, err
		}
		return NewRedisTokenStorage(client, config.RedisSentinelConfig.Namespace), nil
	}
	if config.StorageType == "memory" {
		slog.Info("Using in memory storage")
		return NewInMemoryTokenStorage(), nil
	}
	return nil, fmt.Errorf("%v is not a valid storage type", config.StorageType)
}

func loadDrivingLicenceCertPool(certPaths []string) (cms.CertPool, error) {
	certPool := &cms.GenericCertPool{}

	for _, certPath := range certPaths {
		data, err := os.ReadFile(certPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read %s: %w", certPath, err)
		}

		// Gen 1 cert are PEM while gen 2 and 3 are DER.
		if block, _ := pem.Decode(data); block != nil {
			err = certPool.Add(block.Bytes)
		} else {
			err = certPool.Add(data)
		}

		if err != nil {
			return nil, fmt.Errorf("failed to add cert %s: %w", certPath, err)
		}

		slog.Info("Loaded driving licence cert", "path", certPath)
	}

	return certPool, nil
}
