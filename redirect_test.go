package feishu_oauth2

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBuildOriginalURL(t *testing.T) {
	tests := []struct {
		name     string
		setup    func() *http.Request
		expected string
	}{
		{
			name: "simple HTTP request",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/path", nil)
				req.Host = "example.com"
				return req
			},
			expected: "http://example.com/path",
		},
		{
			name: "HTTPS request",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/path", nil)
				req.Host = "example.com"
				req.TLS = &tls.ConnectionState{}
				return req
			},
			expected: "https://example.com/path",
		},
		{
			name: "with query parameters",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/path?foo=bar&baz=qux", nil)
				req.Host = "example.com"
				return req
			},
			expected: "http://example.com/path?foo=bar&baz=qux",
		},
		{
			name: "with X-Forwarded-Proto header",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/path", nil)
				req.Host = "example.com"
				req.Header.Set("X-Forwarded-Proto", "https")
				return req
			},
			expected: "https://example.com/path",
		},
		{
			name: "with X-Forwarded-Host header",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/path", nil)
				req.Host = "original.com"
				req.Header.Set("X-Forwarded-Host", "forwarded.com")
				return req
			},
			expected: "http://forwarded.com/path",
		},
		{
			name: "with both forwarded headers",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/path", nil)
				req.Host = "original.com"
				req.Header.Set("X-Forwarded-Proto", "https")
				req.Header.Set("X-Forwarded-Host", "forwarded.com")
				return req
			},
			expected: "https://forwarded.com/path",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := tt.setup()
			url := BuildOriginalURL(req)
			if url != tt.expected {
				t.Errorf("BuildOriginalURL() = %v, want %v", url, tt.expected)
			}
		})
	}
}

func TestRedirectManager_RedirectToAuthService(t *testing.T) {
	rm := NewRedirectManager("https://auth.example.com")

	req := httptest.NewRequest("GET", "https://app.example.com/protected", nil)
	req.Host = "app.example.com"

	w := httptest.NewRecorder()
	rm.RedirectToAuthService(w, req)

	// Check status code
	if w.Code != http.StatusFound {
		t.Errorf("Status code = %v, want %v", w.Code, http.StatusFound)
	}

	// Check Location header
	location := w.Header().Get("Location")
	if location == "" {
		t.Fatal("Location header not set")
	}

	// Location should contain auth service URL and encoded redirect URL
	if !contains(location, "https://auth.example.com") {
		t.Errorf("Location should contain auth service URL, got %v", location)
	}
	if !contains(location, "redirect=") {
		t.Errorf("Location should contain redirect parameter, got %v", location)
	}
}

func TestGetRedirectURL(t *testing.T) {
	tests := []struct {
		name    string
		setup   func() *http.Request
		want    string
		wantErr bool
	}{
		{
			name: "valid redirect URL",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/?redirect=https://app.example.com/protected", nil)
				return req
			},
			want:    "https://app.example.com/protected",
			wantErr: false,
		},
		{
			name: "URL encoded redirect",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/?redirect=https%3A%2F%2Fapp.example.com%2Fprotected", nil)
				return req
			},
			want:    "https://app.example.com/protected",
			wantErr: false,
		},
		{
			name: "no redirect parameter",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/", nil)
				return req
			},
			want:    "",
			wantErr: true,
		},
		{
			name: "empty redirect parameter",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/?redirect=", nil)
				return req
			},
			want:    "",
			wantErr: true,
		},
		{
			name: "invalid URL scheme",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/?redirect=javascript:alert(1)", nil)
				return req
			},
			want:    "",
			wantErr: true,
		},
		{
			name: "ftp scheme (invalid)",
			setup: func() *http.Request {
				req := httptest.NewRequest("GET", "/?redirect=ftp://example.com", nil)
				return req
			},
			want:    "",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := tt.setup()
			got, err := GetRedirectURL(req)
			if (err != nil) != tt.wantErr {
				t.Errorf("GetRedirectURL() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("GetRedirectURL() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRedirectToOriginalURL(t *testing.T) {
	tests := []struct {
		name            string
		setup           func() *http.Request
		defaultURL      string
		expectedStatus  int
		expectedContain string
	}{
		{
			name: "valid redirect URL",
			setup: func() *http.Request {
				return httptest.NewRequest("GET", "/?redirect=https://app.example.com/protected", nil)
			},
			defaultURL:      "/",
			expectedStatus:  http.StatusFound,
			expectedContain: "https://app.example.com/protected",
		},
		{
			name: "no redirect URL - use default",
			setup: func() *http.Request {
				return httptest.NewRequest("GET", "/", nil)
			},
			defaultURL:      "/dashboard",
			expectedStatus:  http.StatusFound,
			expectedContain: "/dashboard",
		},
		{
			name: "invalid redirect URL - use default",
			setup: func() *http.Request {
				return httptest.NewRequest("GET", "/?redirect=invalid", nil)
			},
			defaultURL:      "/home",
			expectedStatus:  http.StatusFound,
			expectedContain: "/home",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := tt.setup()
			w := httptest.NewRecorder()

			RedirectToOriginalURL(w, req, tt.defaultURL)

			if w.Code != tt.expectedStatus {
				t.Errorf("Status code = %v, want %v", w.Code, tt.expectedStatus)
			}

			location := w.Header().Get("Location")
			if location == "" {
				t.Fatal("Location header not set")
			}

			if !contains(location, tt.expectedContain) {
				t.Errorf("Location = %v, should contain %v", location, tt.expectedContain)
			}
		})
	}
}

func TestStateManager_GenerateState(t *testing.T) {
	key := make([]byte, 32)
	crypto, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("NewCryptoManager() error = %v", err)
	}

	sm := NewStateManager(crypto)

	tests := []struct {
		name        string
		redirectURL string
	}{
		{
			name:        "simple redirect URL",
			redirectURL: "https://app.example.com/protected",
		},
		{
			name:        "redirect URL with query params",
			redirectURL: "https://app.example.com/protected?foo=bar",
		},
		{
			name:        "empty redirect URL",
			redirectURL: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, err := sm.GenerateState(tt.redirectURL)
			if err != nil {
				t.Fatalf("GenerateState() error = %v", err)
			}

			if state == "" {
				t.Error("GenerateState() returned empty state")
			}

			// State should contain a dot separator
			if !contains(state, ".") {
				t.Error("State should contain dot separator")
			}

			// Generate another state and ensure they're different
			state2, err := sm.GenerateState(tt.redirectURL)
			if err != nil {
				t.Fatalf("GenerateState() error = %v", err)
			}

			if state == state2 {
				t.Error("Two generated states are identical (should be different)")
			}
		})
	}
}

func TestStateManager_VerifyState(t *testing.T) {
	key := make([]byte, 32)
	crypto, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("NewCryptoManager() error = %v", err)
	}

	sm := NewStateManager(crypto)

	tests := []struct {
		name        string
		redirectURL string
	}{
		{
			name:        "simple redirect URL",
			redirectURL: "https://app.example.com/protected",
		},
		{
			name:        "complex redirect URL",
			redirectURL: "https://app.example.com/protected?foo=bar&baz=qux",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Generate state
			state, err := sm.GenerateState(tt.redirectURL)
			if err != nil {
				t.Fatalf("GenerateState() error = %v", err)
			}

			// Verify state with correct redirect URL
			valid, err := sm.VerifyState(state, tt.redirectURL)
			if err != nil {
				t.Fatalf("VerifyState() error = %v", err)
			}
			if !valid {
				t.Error("VerifyState() = false, want true")
			}

			// Verify state with wrong redirect URL
			valid, err = sm.VerifyState(state, "https://wrong.example.com")
			if err != nil {
				t.Fatalf("VerifyState() error = %v", err)
			}
			if valid {
				t.Error("VerifyState() with wrong redirect URL should be false")
			}

			// Verify with invalid state format
			valid, err = sm.VerifyState("invalid_state", tt.redirectURL)
			if err == nil {
				t.Error("VerifyState() with invalid state should error")
			}
			if valid {
				t.Error("VerifyState() with invalid state should be false")
			}
		})
	}
}

func TestStateManager_CSRF_Protection(t *testing.T) {
	// Test that state provides CSRF protection
	key := make([]byte, 32)
	crypto, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("NewCryptoManager() error = %v", err)
	}

	sm := NewStateManager(crypto)

	redirectURL := "https://app.example.com/protected"

	// Attacker generates a state
	attackerState, err := sm.GenerateState("https://attacker.com/malicious")
	if err != nil {
		t.Fatalf("GenerateState() error = %v", err)
	}

	// Victim tries to verify with legitimate redirect URL
	valid, err := sm.VerifyState(attackerState, redirectURL)
	if err != nil {
		t.Fatalf("VerifyState() error = %v", err)
	}

	// Should not be valid (CSRF protection)
	if valid {
		t.Error("CSRF attack succeeded - state should not be valid with different redirect URL")
	}
}

func TestEncodeDecodeRedirectURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{
			name: "simple URL",
			url:  "https://example.com",
		},
		{
			name: "URL with path",
			url:  "https://example.com/path/to/page",
		},
		{
			name: "URL with query params",
			url:  "https://example.com/path?foo=bar&baz=qux",
		},
		{
			name: "URL with fragment",
			url:  "https://example.com/path#section",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Encode
			encoded := EncodeRedirectURL(tt.url)
			if encoded == "" {
				t.Error("EncodeRedirectURL() returned empty string")
			}

			// Decode
			decoded, err := DecodeRedirectURL(encoded)
			if err != nil {
				t.Fatalf("DecodeRedirectURL() error = %v", err)
			}

			if decoded != tt.url {
				t.Errorf("DecodeRedirectURL() = %v, want %v", decoded, tt.url)
			}
		})
	}
}

func TestDecodeRedirectURL_InvalidData(t *testing.T) {
	tests := []struct {
		name    string
		encoded string
	}{
		{
			name:    "invalid base64",
			encoded: "not-valid-base64!@#$",
		},
		// Note: empty string decodes to empty bytes without error in base64
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecodeRedirectURL(tt.encoded)
			if err == nil {
				t.Error("DecodeRedirectURL() expected error but got none")
			}
		})
	}
}

func TestDecodeRedirectURL_EmptyString(t *testing.T) {
	// Empty string decodes successfully to empty string
	result, err := DecodeRedirectURL("")
	if err != nil {
		t.Errorf("DecodeRedirectURL(\"\") error = %v", err)
	}
	if result != "" {
		t.Errorf("DecodeRedirectURL(\"\") = %v, want empty string", result)
	}
}

// Helper function
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > len(substr) && containsSubstring(s, substr))
}

func containsSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
