package feishu_oauth2

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func createTestCookieStorage(t *testing.T) (*CookieStorage, *SessionManager) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	crypto, err := NewCryptoManager(key, nil)
	if err != nil {
		t.Fatalf("NewCryptoManager() error = %v", err)
	}

	sessionManager := NewSessionManager(crypto, 24*time.Hour)

	config := &StorageConfig{
		Mode:             StorageModeCookie,
		CookieName:       "test_session",
		CookieDomain:     ".example.com",
		CookiePath:       "/",
		CookieSecure:     true,
		CookieHTTPOnly:   true,
		CookieSameSite:   http.SameSiteLaxMode,
		CookieExpiration: 24 * time.Hour,
		SessionManager:   sessionManager,
	}

	storage := NewCookieStorage(config)
	return storage, sessionManager
}

func TestCookieStorage_SaveSession(t *testing.T) {
	storage, sessionManager := createTestCookieStorage(t)

	session, err := sessionManager.CreateSession(
		"user123",
		"Test User",
		"test@example.com",
		"https://example.com/avatar.jpg",
		"access_token",
		"refresh_token",
	)
	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}

	// Create a response recorder
	w := httptest.NewRecorder()

	// Save session
	err = storage.SaveSession(context.Background(), session, w)
	if err != nil {
		t.Fatalf("SaveSession() error = %v", err)
	}

	// Check that cookies were set
	cookies := w.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("No cookies were set")
	}

	// Find the session cookie and signature cookie
	var sessionCookie, signatureCookie *http.Cookie
	for _, cookie := range cookies {
		if cookie.Name == "test_session" {
			sessionCookie = cookie
		} else if cookie.Name == "test_session_sig" {
			signatureCookie = cookie
		}
	}

	if sessionCookie == nil {
		t.Fatal("Session cookie not found")
	}
	if signatureCookie == nil {
		t.Fatal("Signature cookie not found")
	}

	// Verify cookie properties
	// Note: httptest may normalize the domain (remove leading dot)
	if sessionCookie.Domain != ".example.com" && sessionCookie.Domain != "example.com" {
		t.Errorf("Cookie domain = %v, want .example.com or example.com", sessionCookie.Domain)
	}
	if sessionCookie.Path != "/" {
		t.Errorf("Cookie path = %v, want /", sessionCookie.Path)
	}
	if !sessionCookie.Secure {
		t.Error("Cookie should be secure")
	}
	if !sessionCookie.HttpOnly {
		t.Error("Cookie should be HttpOnly")
	}
	if sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("Cookie SameSite = %v, want %v", sessionCookie.SameSite, http.SameSiteLaxMode)
	}

	// Check that cookie value is not empty
	if sessionCookie.Value == "" {
		t.Error("Session cookie value is empty")
	}
	if signatureCookie.Value == "" {
		t.Error("Signature cookie value is empty")
	}
}

func TestCookieStorage_GetSession(t *testing.T) {
	storage, sessionManager := createTestCookieStorage(t)

	original, err := sessionManager.CreateSession(
		"user123",
		"Test User",
		"test@example.com",
		"https://example.com/avatar.jpg",
		"access_token",
		"refresh_token",
	)
	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}

	// Save session
	w := httptest.NewRecorder()
	err = storage.SaveSession(context.Background(), original, w)
	if err != nil {
		t.Fatalf("SaveSession() error = %v", err)
	}

	// Create a request with the cookies
	req := httptest.NewRequest("GET", "/", nil)
	for _, cookie := range w.Result().Cookies() {
		req.AddCookie(cookie)
	}

	// Get session
	retrieved, err := storage.GetSession(context.Background(), req)
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}

	// Compare
	if retrieved.ID != original.ID {
		t.Errorf("ID = %v, want %v", retrieved.ID, original.ID)
	}
	if retrieved.UserID != original.UserID {
		t.Errorf("UserID = %v, want %v", retrieved.UserID, original.UserID)
	}
	if retrieved.Email != original.Email {
		t.Errorf("Email = %v, want %v", retrieved.Email, original.Email)
	}
}

func TestCookieStorage_GetSession_NoCookie(t *testing.T) {
	storage, _ := createTestCookieStorage(t)

	// Create a request without cookies
	req := httptest.NewRequest("GET", "/", nil)

	// Try to get session
	_, err := storage.GetSession(context.Background(), req)
	if err == nil {
		t.Error("GetSession() expected error but got none")
	}
}

func TestCookieStorage_GetSession_InvalidSignature(t *testing.T) {
	storage, sessionManager := createTestCookieStorage(t)

	session, err := sessionManager.CreateSession(
		"user123",
		"Test User",
		"test@example.com",
		"",
		"",
		"",
	)
	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}

	// Save session
	w := httptest.NewRecorder()
	err = storage.SaveSession(context.Background(), session, w)
	if err != nil {
		t.Fatalf("SaveSession() error = %v", err)
	}

	// Create a request with cookies
	req := httptest.NewRequest("GET", "/", nil)
	cookies := w.Result().Cookies()

	// Add session cookie but modify signature
	for _, cookie := range cookies {
		if cookie.Name == "test_session" {
			req.AddCookie(cookie)
		} else if cookie.Name == "test_session_sig" {
			// Add invalid signature
			invalidCookie := &http.Cookie{
				Name:  cookie.Name,
				Value: "invalid_signature",
			}
			req.AddCookie(invalidCookie)
		}
	}

	// Try to get session (should fail due to invalid signature)
	_, err = storage.GetSession(context.Background(), req)
	if err == nil {
		t.Error("GetSession() with invalid signature should fail")
	}
}

func TestCookieStorage_GetSession_ExpiredSession(t *testing.T) {
	storage, _ := createTestCookieStorage(t)

	// Create an expired session manually
	key := make([]byte, 32)
	crypto, _ := NewCryptoManager(key, nil)
	sessionManager := NewSessionManager(crypto, -1*time.Hour) // Expired

	expiredSession, err := sessionManager.CreateSession(
		"user123",
		"Test",
		"test@example.com",
		"",
		"",
		"",
	)
	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}

	// Save expired session
	w := httptest.NewRecorder()
	err = storage.SaveSession(context.Background(), expiredSession, w)
	if err != nil {
		t.Fatalf("SaveSession() error = %v", err)
	}

	// Create request with cookies
	req := httptest.NewRequest("GET", "/", nil)
	for _, cookie := range w.Result().Cookies() {
		req.AddCookie(cookie)
	}

	// Try to get session (should fail due to expiration)
	_, err = storage.GetSession(context.Background(), req)
	if err == nil {
		t.Error("GetSession() with expired session should fail")
	}
}

func TestCookieStorage_DeleteSession(t *testing.T) {
	storage, sessionManager := createTestCookieStorage(t)

	session, err := sessionManager.CreateSession(
		"user123",
		"Test",
		"test@example.com",
		"",
		"",
		"",
	)
	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}

	// Delete session
	w := httptest.NewRecorder()
	err = storage.DeleteSession(context.Background(), session.ID, w)
	if err != nil {
		t.Fatalf("DeleteSession() error = %v", err)
	}

	// Check that cookies were set to expire
	cookies := w.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("No cookies were set")
	}

	for _, cookie := range cookies {
		if cookie.MaxAge != -1 {
			t.Errorf("Cookie MaxAge = %v, want -1 (expired)", cookie.MaxAge)
		}
		if !cookie.Expires.Before(time.Now()) {
			t.Error("Cookie should be expired")
		}
		if cookie.Value != "" {
			t.Error("Cookie value should be empty")
		}
	}
}

func TestCookieStorage_ValidateSession(t *testing.T) {
	storage, sessionManager := createTestCookieStorage(t)

	tests := []struct {
		name    string
		setup   func() *http.Request
		want    bool
		wantErr bool
	}{
		{
			name: "valid session",
			setup: func() *http.Request {
				session, _ := sessionManager.CreateSession("user123", "Test", "test@example.com", "", "", "")
				w := httptest.NewRecorder()
				storage.SaveSession(context.Background(), session, w)
				req := httptest.NewRequest("GET", "/", nil)
				for _, cookie := range w.Result().Cookies() {
					req.AddCookie(cookie)
				}
				return req
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "no cookies",
			setup: func() *http.Request {
				return httptest.NewRequest("GET", "/", nil)
			},
			want:    false,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := tt.setup()
			valid, err := storage.ValidateSession(context.Background(), req)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateSession() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if valid != tt.want {
				t.Errorf("ValidateSession() = %v, want %v", valid, tt.want)
			}
		})
	}
}

func TestCookieStorage_Close(t *testing.T) {
	storage, _ := createTestCookieStorage(t)

	err := storage.Close()
	if err != nil {
		t.Errorf("Close() error = %v", err)
	}
}

func TestCookieStorage_SaveSession_NilSession(t *testing.T) {
	storage, _ := createTestCookieStorage(t)

	w := httptest.NewRecorder()
	err := storage.SaveSession(context.Background(), nil, w)
	if err == nil {
		t.Error("SaveSession() with nil session should fail")
	}
}

func TestCookieStorage_RoundTrip(t *testing.T) {
	// Test complete round trip: save -> get -> delete
	storage, sessionManager := createTestCookieStorage(t)

	// Create session
	original, err := sessionManager.CreateSession(
		"user123",
		"Test User",
		"test@example.com",
		"https://example.com/avatar.jpg",
		"access_token",
		"refresh_token",
	)
	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}

	// Save
	w1 := httptest.NewRecorder()
	err = storage.SaveSession(context.Background(), original, w1)
	if err != nil {
		t.Fatalf("SaveSession() error = %v", err)
	}

	// Get
	req := httptest.NewRequest("GET", "/", nil)
	for _, cookie := range w1.Result().Cookies() {
		req.AddCookie(cookie)
	}

	retrieved, err := storage.GetSession(context.Background(), req)
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}

	if retrieved.UserID != original.UserID {
		t.Errorf("Retrieved session UserID = %v, want %v", retrieved.UserID, original.UserID)
	}

	// Delete
	w2 := httptest.NewRecorder()
	err = storage.DeleteSession(context.Background(), original.ID, w2)
	if err != nil {
		t.Fatalf("DeleteSession() error = %v", err)
	}

	// Verify deletion
	req2 := httptest.NewRequest("GET", "/", nil)
	for _, cookie := range w2.Result().Cookies() {
		req2.AddCookie(cookie)
	}

	_, err = storage.GetSession(context.Background(), req2)
	if err == nil {
		t.Error("GetSession() after delete should fail")
	}
}
