package feishu_oauth2

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestHandlerConfig_Validate(t *testing.T) {
	validKey := base64.StdEncoding.EncodeToString(make([]byte, 32))

	tests := []struct {
		name    string
		config  *HandlerConfig
		wantErr bool
	}{
		{
			name: "valid auth service config",
			config: &HandlerConfig{
				Mode:          ModeAuthService,
				AppID:         "app123",
				AppSecret:     "secret123",
				EncryptionKey: validKey,
				CallbackURL:   "https://auth.example.com/callback",
			},
			wantErr: false,
		},
		{
			name: "valid protected service config",
			config: &HandlerConfig{
				Mode:           ModeProtectedService,
				AppID:          "app123",
				AppSecret:      "secret123",
				EncryptionKey:  validKey,
				AuthServiceURL: "https://auth.example.com",
			},
			wantErr: false,
		},
		{
			name: "missing app_id",
			config: &HandlerConfig{
				Mode:          ModeAuthService,
				AppSecret:     "secret123",
				EncryptionKey: validKey,
				CallbackURL:   "https://auth.example.com/callback",
			},
			wantErr: true,
		},
		{
			name: "missing app_secret",
			config: &HandlerConfig{
				Mode:          ModeAuthService,
				AppID:         "app123",
				EncryptionKey: validKey,
				CallbackURL:   "https://auth.example.com/callback",
			},
			wantErr: true,
		},
		{
			name: "missing encryption_key",
			config: &HandlerConfig{
				Mode:        ModeAuthService,
				AppID:       "app123",
				AppSecret:   "secret123",
				CallbackURL: "https://auth.example.com/callback",
			},
			wantErr: true,
		},
		{
			name: "invalid encryption_key - not base64",
			config: &HandlerConfig{
				Mode:          ModeAuthService,
				AppID:         "app123",
				AppSecret:     "secret123",
				EncryptionKey: "not-valid-base64!@#$",
				CallbackURL:   "https://auth.example.com/callback",
			},
			wantErr: true,
		},
		{
			name: "invalid encryption_key - wrong size",
			config: &HandlerConfig{
				Mode:          ModeAuthService,
				AppID:         "app123",
				AppSecret:     "secret123",
				EncryptionKey: base64.StdEncoding.EncodeToString(make([]byte, 16)),
				CallbackURL:   "https://auth.example.com/callback",
			},
			wantErr: true,
		},
		{
			name: "auth service - missing callback_url",
			config: &HandlerConfig{
				Mode:          ModeAuthService,
				AppID:         "app123",
				AppSecret:     "secret123",
				EncryptionKey: validKey,
			},
			wantErr: true,
		},
		{
			name: "protected service - missing auth_service_url",
			config: &HandlerConfig{
				Mode:          ModeProtectedService,
				AppID:         "app123",
				AppSecret:     "secret123",
				EncryptionKey: validKey,
			},
			wantErr: true,
		},
		{
			name: "invalid mode",
			config: &HandlerConfig{
				Mode:          "invalid_mode",
				AppID:         "app123",
				AppSecret:     "secret123",
				EncryptionKey: validKey,
			},
			wantErr: true,
		},
		{
			name: "valid with cookie storage mode",
			config: &HandlerConfig{
				Mode:          ModeAuthService,
				AppID:         "app123",
				AppSecret:     "secret123",
				EncryptionKey: validKey,
				CallbackURL:   "https://auth.example.com/callback",
				StorageMode:   StorageModeCookie,
			},
			wantErr: false,
		},
		{
			name: "redis storage mode - missing redis_url",
			config: &HandlerConfig{
				Mode:          ModeAuthService,
				AppID:         "app123",
				AppSecret:     "secret123",
				EncryptionKey: validKey,
				CallbackURL:   "https://auth.example.com/callback",
				StorageMode:   StorageModeRedis,
			},
			wantErr: true,
		},
		{
			name: "redis storage mode - with redis_url",
			config: &HandlerConfig{
				Mode:          ModeAuthService,
				AppID:         "app123",
				AppSecret:     "secret123",
				EncryptionKey: validKey,
				CallbackURL:   "https://auth.example.com/callback",
				StorageMode:   StorageModeRedis,
				RedisURL:      "redis://localhost:6379",
			},
			wantErr: false,
		},
		{
			name: "invalid storage mode",
			config: &HandlerConfig{
				Mode:          ModeAuthService,
				AppID:         "app123",
				AppSecret:     "secret123",
				EncryptionKey: validKey,
				CallbackURL:   "https://auth.example.com/callback",
				StorageMode:   "invalid",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestHandlerConfig_GetEffectiveConfig(t *testing.T) {
	validKey := base64.StdEncoding.EncodeToString(make([]byte, 32))

	tests := []struct {
		name           string
		config         *HandlerConfig
		checkCookieName string
		checkExpiration time.Duration
		checkPoolSize   int
		checkMode       StorageMode
	}{
		{
			name: "with explicit values",
			config: &HandlerConfig{
				AppID:            "app123",
				AppSecret:        "secret123",
				EncryptionKey:    validKey,
				CookieName:       "custom_cookie",
				CookieExpiration: 12 * time.Hour,
				RedisPoolSize:    20,
				StorageMode:      StorageModeRedis,
			},
			checkCookieName: "custom_cookie",
			checkExpiration: 12 * time.Hour,
			checkPoolSize:   20,
			checkMode:       StorageModeRedis,
		},
		{
			name: "with defaults",
			config: &HandlerConfig{
				AppID:         "app123",
				AppSecret:     "secret123",
				EncryptionKey: validKey,
			},
			checkCookieName: "feishu_sso",
			checkExpiration: 24 * time.Hour,
			checkPoolSize:   10,
			checkMode:       StorageModeCookie,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			effectiveConfig, err := tt.config.GetEffectiveConfig()
			if err != nil {
				t.Fatalf("GetEffectiveConfig() error = %v", err)
			}

			if effectiveConfig.CookieName != tt.checkCookieName {
				t.Errorf("CookieName = %v, want %v", effectiveConfig.CookieName, tt.checkCookieName)
			}

			if effectiveConfig.CookieExpiration != tt.checkExpiration {
				t.Errorf("CookieExpiration = %v, want %v", effectiveConfig.CookieExpiration, tt.checkExpiration)
			}

			if effectiveConfig.RedisPoolSize != tt.checkPoolSize {
				t.Errorf("RedisPoolSize = %v, want %v", effectiveConfig.RedisPoolSize, tt.checkPoolSize)
			}

			if effectiveConfig.StorageMode != tt.checkMode {
				t.Errorf("StorageMode = %v, want %v", effectiveConfig.StorageMode, tt.checkMode)
			}
		})
	}
}

func TestGetStorageConfig(t *testing.T) {
	validKey := base64.StdEncoding.EncodeToString(make([]byte, 32))

	config := &Config{
		AppID:            "app123",
		AppSecret:        "secret123",
		EncryptionKey:    validKey,
		CookieName:       "test_cookie",
		CookieDomain:     ".example.com",
		CookieExpiration: 24 * time.Hour,
		StorageMode:      StorageModeCookie,
		RedisURL:         "redis://localhost:6379",
		RedisPoolSize:    10,
	}

	key, _ := base64.StdEncoding.DecodeString(validKey)
	crypto, _ := NewCryptoManager(key, nil)
	sessionManager := NewSessionManager(crypto, config.CookieExpiration)

	storageConfig, err := GetStorageConfig(config, sessionManager)
	if err != nil {
		t.Fatalf("GetStorageConfig() error = %v", err)
	}

	if storageConfig.Mode != config.StorageMode {
		t.Errorf("Mode = %v, want %v", storageConfig.Mode, config.StorageMode)
	}

	if storageConfig.CookieName != config.CookieName {
		t.Errorf("CookieName = %v, want %v", storageConfig.CookieName, config.CookieName)
	}

	if storageConfig.CookieDomain != config.CookieDomain {
		t.Errorf("CookieDomain = %v, want %v", storageConfig.CookieDomain, config.CookieDomain)
	}

	if storageConfig.CookiePath != "/" {
		t.Errorf("CookiePath = %v, want /", storageConfig.CookiePath)
	}

	if !storageConfig.CookieSecure {
		t.Error("CookieSecure should be true")
	}

	if !storageConfig.CookieHTTPOnly {
		t.Error("CookieHTTPOnly should be true")
	}

	if storageConfig.RedisURL != config.RedisURL {
		t.Errorf("RedisURL = %v, want %v", storageConfig.RedisURL, config.RedisURL)
	}

	if storageConfig.RedisPoolSize != config.RedisPoolSize {
		t.Errorf("RedisPoolSize = %v, want %v", storageConfig.RedisPoolSize, config.RedisPoolSize)
	}

	if storageConfig.SessionManager != sessionManager {
		t.Error("SessionManager not set correctly")
	}
}

func TestDefaultStorageConfig(t *testing.T) {
	key := make([]byte, 32)
	crypto, _ := NewCryptoManager(key, nil)
	sessionManager := NewSessionManager(crypto, 24*time.Hour)

	config := DefaultStorageConfig(sessionManager)

	if config.Mode != StorageModeCookie {
		t.Errorf("Mode = %v, want %v", config.Mode, StorageModeCookie)
	}

	if config.CookieName != "feishu_sso" {
		t.Errorf("CookieName = %v, want feishu_sso", config.CookieName)
	}

	if config.CookiePath != "/" {
		t.Errorf("CookiePath = %v, want /", config.CookiePath)
	}

	if !config.CookieSecure {
		t.Error("CookieSecure should be true")
	}

	if !config.CookieHTTPOnly {
		t.Error("CookieHTTPOnly should be true")
	}

	if config.RedisPoolSize != 10 {
		t.Errorf("RedisPoolSize = %v, want 10", config.RedisPoolSize)
	}

	if config.SessionManager != sessionManager {
		t.Error("SessionManager not set correctly")
	}
}

func TestServiceMode_Values(t *testing.T) {
	if ModeAuthService != "auth_service" {
		t.Errorf("ModeAuthService = %v, want auth_service", ModeAuthService)
	}

	if ModeProtectedService != "protected_service" {
		t.Errorf("ModeProtectedService = %v, want protected_service", ModeProtectedService)
	}
}

func TestStorageMode_Values(t *testing.T) {
	if StorageModeCookie != "cookie" {
		t.Errorf("StorageModeCookie = %v, want cookie", StorageModeCookie)
	}

	if StorageModeRedis != "redis" {
		t.Errorf("StorageModeRedis = %v, want redis", StorageModeRedis)
	}

	if StorageModeHybrid != "hybrid" {
		t.Errorf("StorageModeHybrid = %v, want hybrid", StorageModeHybrid)
	}
}
