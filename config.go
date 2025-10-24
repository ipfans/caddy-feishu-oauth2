package feishu_oauth2

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// ServiceMode defines the mode of operation for the plugin
type ServiceMode string

const (
	// ModeAuthService indicates this is the authentication service
	ModeAuthService ServiceMode = "auth_service"

	// ModeProtectedService indicates this is a protected service
	ModeProtectedService ServiceMode = "protected_service"
)

// Config represents the global SSO configuration
type Config struct {
	// Feishu app credentials
	AppID     string `json:"app_id"`
	AppSecret string `json:"app_secret"`

	// Session encryption
	EncryptionKey string `json:"encryption_key"` // Base64 encoded 32-byte key

	// Cookie settings
	CookieName       string        `json:"cookie_name"`
	CookieDomain     string        `json:"cookie_domain"`
	CookieExpiration time.Duration `json:"cookie_expiration"`

	// Storage settings
	StorageMode   StorageMode `json:"storage_mode"`
	RedisURL      string      `json:"redis_url"`
	RedisPoolSize int         `json:"redis_pool_size"`

	// Auth service URL
	AuthServiceURL string `json:"auth_service_url"`
}

// HandlerConfig represents the per-handler configuration
type HandlerConfig struct {
	// Reference to global config (optional)
	ConfigName string `json:"config_name,omitempty"`

	// Mode: auth_service or protected_service
	Mode ServiceMode `json:"mode"`

	// Auth service specific settings
	CallbackURL string `json:"callback_url,omitempty"`

	// Protected service specific settings
	ProtectedPaths []string `json:"protected_paths,omitempty"`

	// Error page content
	ErrorPage string `json:"error_page,omitempty"`

	// Show error details to users (for debugging)
	ShowErrorDetails bool `json:"show_error_details,omitempty"`

	// Inline configuration (if not using global config)
	AppID            string        `json:"app_id,omitempty"`
	AppSecret        string        `json:"app_secret,omitempty"`
	EncryptionKey    string        `json:"encryption_key,omitempty"`
	CookieName       string        `json:"cookie_name,omitempty"`
	CookieDomain     string        `json:"cookie_domain,omitempty"`
	CookieExpiration time.Duration `json:"cookie_expiration,omitempty"`
	StorageMode      StorageMode   `json:"storage_mode,omitempty"`
	RedisURL         string        `json:"redis_url,omitempty"`
	RedisPoolSize    int           `json:"redis_pool_size,omitempty"`
	AuthServiceURL   string        `json:"auth_service_url,omitempty"`
}

// UnmarshalCaddyfile implements caddyfile.Unmarshaler
func (hc *HandlerConfig) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	// Default values
	hc.Mode = ModeProtectedService
	hc.StorageMode = StorageModeCookie
	hc.CookieName = "feishu_sso"
	hc.CookieExpiration = 24 * time.Hour
	hc.RedisPoolSize = 10

	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "config":
				if !d.Args(&hc.ConfigName) {
					return d.ArgErr()
				}

			case "mode":
				var mode string
				if !d.Args(&mode) {
					return d.ArgErr()
				}
				hc.Mode = ServiceMode(mode)

			case "callback_url":
				if !d.Args(&hc.CallbackURL) {
					return d.ArgErr()
				}

			case "protected_paths":
				hc.ProtectedPaths = d.RemainingArgs()

			case "error_page":
				if !d.Args(&hc.ErrorPage) {
					return d.ArgErr()
				}

			case "show_error_details":
				hc.ShowErrorDetails = true

			case "app_id":
				if !d.Args(&hc.AppID) {
					return d.ArgErr()
				}

			case "app_secret":
				if !d.Args(&hc.AppSecret) {
					return d.ArgErr()
				}

			case "encryption_key":
				if !d.Args(&hc.EncryptionKey) {
					return d.ArgErr()
				}

			case "cookie_name":
				if !d.Args(&hc.CookieName) {
					return d.ArgErr()
				}

			case "cookie_domain":
				if !d.Args(&hc.CookieDomain) {
					return d.ArgErr()
				}

			case "cookie_expiration":
				var expirationStr string
				if !d.Args(&expirationStr) {
					return d.ArgErr()
				}
				expiration, err := time.ParseDuration(expirationStr)
				if err != nil {
					return d.Errf("invalid cookie_expiration: %v", err)
				}
				hc.CookieExpiration = expiration

			case "storage_mode":
				var mode string
				if !d.Args(&mode) {
					return d.ArgErr()
				}
				hc.StorageMode = StorageMode(mode)

			case "redis_url":
				if !d.Args(&hc.RedisURL) {
					return d.ArgErr()
				}

			case "redis_pool_size":
				var sizeStr string
				if !d.Args(&sizeStr) {
					return d.ArgErr()
				}
				var size int
				if _, err := fmt.Sscanf(sizeStr, "%d", &size); err != nil {
					return d.Errf("invalid redis_pool_size: %v", err)
				}
				hc.RedisPoolSize = size

			case "auth_service_url":
				if !d.Args(&hc.AuthServiceURL) {
					return d.ArgErr()
				}

			default:
				return d.Errf("unknown subdirective: %s", d.Val())
			}
		}
	}

	return nil
}

// Validate validates the handler configuration
func (hc *HandlerConfig) Validate() error {
	// Determine effective config (inline or via config reference)
	appID := hc.AppID
	appSecret := hc.AppSecret
	encryptionKey := hc.EncryptionKey
	authServiceURL := hc.AuthServiceURL

	// Basic validation
	if appID == "" {
		return fmt.Errorf("app_id is required")
	}

	if appSecret == "" {
		return fmt.Errorf("app_secret is required")
	}

	if encryptionKey == "" {
		return fmt.Errorf("encryption_key is required")
	}

	// Validate encryption key
	key, err := base64.StdEncoding.DecodeString(encryptionKey)
	if err != nil {
		return fmt.Errorf("encryption_key must be valid base64: %w", err)
	}
	if len(key) != 32 {
		return fmt.Errorf("encryption_key must be 32 bytes (got %d bytes)", len(key))
	}

	// Mode specific validation
	switch hc.Mode {
	case ModeAuthService:
		if hc.CallbackURL == "" {
			return fmt.Errorf("callback_url is required for auth_service mode")
		}

	case ModeProtectedService:
		if authServiceURL == "" {
			return fmt.Errorf("auth_service_url is required for protected_service mode")
		}

	default:
		return fmt.Errorf("invalid mode: %s (must be auth_service or protected_service)", hc.Mode)
	}

	// Storage mode validation
	switch hc.StorageMode {
	case StorageModeCookie, StorageModeRedis, StorageModeHybrid:
		// Valid modes
	case "":
		hc.StorageMode = StorageModeCookie // Default
	default:
		return fmt.Errorf("invalid storage_mode: %s", hc.StorageMode)
	}

	// Redis validation
	if hc.StorageMode == StorageModeRedis || hc.StorageMode == StorageModeHybrid {
		if hc.RedisURL == "" {
			return fmt.Errorf("redis_url is required for redis or hybrid storage mode")
		}
	}

	return nil
}

// GetEffectiveConfig returns the effective configuration (merging global and local)
func (hc *HandlerConfig) GetEffectiveConfig() (*Config, error) {
	config := &Config{
		AppID:            hc.AppID,
		AppSecret:        hc.AppSecret,
		EncryptionKey:    hc.EncryptionKey,
		CookieName:       hc.CookieName,
		CookieDomain:     hc.CookieDomain,
		CookieExpiration: hc.CookieExpiration,
		StorageMode:      hc.StorageMode,
		RedisURL:         hc.RedisURL,
		RedisPoolSize:    hc.RedisPoolSize,
		AuthServiceURL:   hc.AuthServiceURL,
	}

	// Apply defaults
	if config.CookieName == "" {
		config.CookieName = "feishu_sso"
	}
	if config.CookieExpiration == 0 {
		config.CookieExpiration = 24 * time.Hour
	}
	if config.RedisPoolSize == 0 {
		config.RedisPoolSize = 10
	}
	if config.StorageMode == "" {
		config.StorageMode = StorageModeCookie
	}

	return config, nil
}

// GetStorageConfig creates a storage configuration from the config
func GetStorageConfig(config *Config, sessionManager *SessionManager) (*StorageConfig, error) {
	storageConfig := &StorageConfig{
		Mode:             config.StorageMode,
		CookieName:       config.CookieName,
		CookieDomain:     config.CookieDomain,
		CookiePath:       "/",
		CookieSecure:     true,
		CookieHTTPOnly:   true,
		CookieSameSite:   http.SameSiteLaxMode,
		CookieExpiration: config.CookieExpiration,
		RedisURL:         config.RedisURL,
		RedisPoolSize:    config.RedisPoolSize,
		SessionManager:   sessionManager,
	}

	return storageConfig, nil
}
