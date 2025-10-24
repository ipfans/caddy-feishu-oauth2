package feishu_oauth2

import (
	"encoding/base64"
	"fmt"
	"net/http"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(FeishuOAuth2{})
}

// FeishuOAuth2 implements a Caddy HTTP handler for Feishu OAuth2 authentication with SSO support
type FeishuOAuth2 struct {
	// Configuration
	HandlerConfig *HandlerConfig `json:"config,omitempty"`

	// Internal components (initialized during provision)
	config           *Config
	crypto           *CryptoManager
	sessionManager   *SessionManager
	storage          SessionStorage
	oauthClient      *OAuthClient
	redirectManager  *RedirectManager
	stateManager     *StateManager
	sessionValidator *SessionValidator
	errorHandler     *ErrorHandler
	ssoCoordinator   *SSOCoordinator
	logger           *zap.Logger
}

// CaddyModule returns the Caddy module information
func (FeishuOAuth2) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.feishu_oauth2",
		New: func() caddy.Module { return new(FeishuOAuth2) },
	}
}

// Provision sets up the module
func (f *FeishuOAuth2) Provision(ctx caddy.Context) error {
	f.logger = ctx.Logger(f)

	// Initialize handler config if not already set
	if f.HandlerConfig == nil {
		f.HandlerConfig = &HandlerConfig{}
	}

	// Validate configuration
	if err := f.HandlerConfig.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	// Get effective configuration
	config, err := f.HandlerConfig.GetEffectiveConfig()
	if err != nil {
		return fmt.Errorf("failed to get effective config: %w", err)
	}
	f.config = config

	// Initialize crypto manager
	encryptionKeyBytes, err := base64.StdEncoding.DecodeString(config.EncryptionKey)
	if err != nil {
		return fmt.Errorf("failed to decode encryption key: %w", err)
	}

	f.crypto, err = NewCryptoManager(encryptionKeyBytes, nil)
	if err != nil {
		return fmt.Errorf("failed to create crypto manager: %w", err)
	}

	// Initialize session manager
	f.sessionManager = NewSessionManager(f.crypto, config.CookieExpiration)

	// Initialize storage
	storageConfig, err := GetStorageConfig(config, f.sessionManager)
	if err != nil {
		return fmt.Errorf("failed to get storage config: %w", err)
	}

	f.storage, err = NewSessionStorage(storageConfig)
	if err != nil {
		return fmt.Errorf("failed to create session storage: %w", err)
	}

	// Initialize OAuth client (for auth service mode)
	if f.HandlerConfig.Mode == ModeAuthService {
		f.oauthClient = NewOAuthClient(
			config.AppID,
			config.AppSecret,
			f.HandlerConfig.CallbackURL,
			f.logger,
		)
	}

	// Initialize redirect manager
	authServiceURL := config.AuthServiceURL
	if f.HandlerConfig.Mode == ModeAuthService {
		// Auth service uses its own URL
		authServiceURL = f.HandlerConfig.CallbackURL
		// Extract base URL (remove /oauth2/callback)
		if len(authServiceURL) > len("/oauth2/callback") {
			authServiceURL = authServiceURL[:len(authServiceURL)-len("/oauth2/callback")]
		}
	}
	f.redirectManager = NewRedirectManager(authServiceURL)

	// Initialize state manager
	f.stateManager = NewStateManager(f.crypto)

	// Initialize error handler
	f.errorHandler = NewErrorHandler(
		f.logger,
		f.HandlerConfig.ErrorPage,
		f.HandlerConfig.ShowErrorDetails,
	)

	// Initialize session validator (for protected service mode)
	f.sessionValidator = NewSessionValidator(
		f.storage,
		f.errorHandler,
		f.HandlerConfig.ProtectedPaths,
		f.logger,
	)

	// Initialize SSO coordinator
	f.ssoCoordinator = NewSSOCoordinator(
		f.HandlerConfig.Mode,
		f.oauthClient,
		f.sessionManager,
		f.storage,
		f.redirectManager,
		f.stateManager,
		f.sessionValidator,
		f.errorHandler,
		f.HandlerConfig.CallbackURL,
		f.logger,
	)

	f.logger.Info("Feishu OAuth2 plugin provisioned",
		zap.String("mode", string(f.HandlerConfig.Mode)),
		zap.String("storage_mode", string(config.StorageMode)),
		zap.String("cookie_domain", config.CookieDomain),
	)

	return nil
}

// Validate validates the module configuration
func (f *FeishuOAuth2) Validate() error {
	if f.HandlerConfig == nil {
		return fmt.Errorf("handler configuration is required")
	}

	return f.HandlerConfig.Validate()
}

// ServeHTTP implements caddyhttp.MiddlewareHandler
func (f *FeishuOAuth2) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// Use SSO coordinator to handle the request
	err := f.ssoCoordinator.HandleRequest(w, r, next)
	if err != nil {
		f.logger.Error("error handling request",
			zap.Error(err),
			zap.String("path", r.URL.Path),
			zap.String("method", r.Method),
		)
		return err
	}

	return nil
}

// Cleanup cleans up resources when the module is unloaded
func (f *FeishuOAuth2) Cleanup() error {
	if f.storage != nil {
		if err := f.storage.Close(); err != nil {
			f.logger.Error("failed to close storage", zap.Error(err))
			return err
		}
	}

	f.logger.Info("Feishu OAuth2 plugin cleaned up")
	return nil
}

// UnmarshalCaddyfile implements caddyfile.Unmarshaler
func (f *FeishuOAuth2) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if f.HandlerConfig == nil {
		f.HandlerConfig = &HandlerConfig{}
	}

	return f.HandlerConfig.UnmarshalCaddyfile(d)
}

// Interface guards
var (
	_ caddy.Provisioner           = (*FeishuOAuth2)(nil)
	_ caddy.Validator             = (*FeishuOAuth2)(nil)
	_ caddy.CleanerUpper          = (*FeishuOAuth2)(nil)
	_ caddyhttp.MiddlewareHandler = (*FeishuOAuth2)(nil)
	_ caddyfile.Unmarshaler       = (*FeishuOAuth2)(nil)
)
