package feishu_oauth2

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.uber.org/zap"
)

func createTestValidator(t *testing.T, protectedPaths []string) (*SessionValidator, *CookieStorage, *SessionManager) {
	key := make([]byte, 32)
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
	errorHandler := NewErrorHandler(zap.NewNop(), "", false)
	validator := NewSessionValidator(storage, errorHandler, protectedPaths, zap.NewNop())

	return validator, storage, sessionManager
}

func TestSessionValidator_ValidateSession(t *testing.T) {
	validator, storage, sessionManager := createTestValidator(t, nil)

	// Create a valid session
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

	// Create request with cookies
	req := httptest.NewRequest("GET", "/", nil)
	for _, cookie := range w.Result().Cookies() {
		req.AddCookie(cookie)
	}

	// Validate session
	validated, err := validator.ValidateSession(context.Background(), req)
	if err != nil {
		t.Fatalf("ValidateSession() error = %v", err)
	}

	if validated == nil {
		t.Fatal("ValidateSession() returned nil")
	}

	if validated.UserID != session.UserID {
		t.Errorf("UserID = %v, want %v", validated.UserID, session.UserID)
	}
}

func TestSessionValidator_ValidateSession_NoSession(t *testing.T) {
	validator, _, _ := createTestValidator(t, nil)

	// Create request without session
	req := httptest.NewRequest("GET", "/", nil)

	// Validate session (should fail)
	_, err := validator.ValidateSession(context.Background(), req)
	if err == nil {
		t.Error("ValidateSession() without session should fail")
	}
}

func TestSessionValidator_ValidateSession_ExpiredSession(t *testing.T) {
	validator, storage, _ := createTestValidator(t, nil)

	// Create crypto manager for expired session
	key := make([]byte, 32)
	crypto, _ := NewCryptoManager(key, nil)
	expiredSessionManager := NewSessionManager(crypto, -1*time.Hour)

	// Create expired session
	expiredSession, err := expiredSessionManager.CreateSession(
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

	// Validate session (should fail due to expiration)
	_, err = validator.ValidateSession(context.Background(), req)
	if err == nil {
		t.Error("ValidateSession() with expired session should fail")
	}
}

func TestSessionValidator_IsPathProtected(t *testing.T) {
	tests := []struct {
		name           string
		protectedPaths []string
		testPath       string
		want           bool
	}{
		{
			name:           "no protected paths - all protected",
			protectedPaths: nil,
			testPath:       "/any/path",
			want:           true,
		},
		{
			name:           "exact match",
			protectedPaths: []string{"/admin"},
			testPath:       "/admin",
			want:           true,
		},
		{
			name:           "exact match - not protected",
			protectedPaths: []string{"/admin"},
			testPath:       "/public",
			want:           false,
		},
		{
			name:           "wildcard match",
			protectedPaths: []string{"/admin/*"},
			testPath:       "/admin/users",
			want:           true,
		},
		{
			name:           "wildcard match - deeper path",
			protectedPaths: []string{"/admin/*"},
			testPath:       "/admin/users/123",
			want:           true,
		},
		{
			name:           "wildcard - base path",
			protectedPaths: []string{"/admin/*"},
			testPath:       "/admin",
			want:           true,
		},
		{
			name:           "wildcard - no match",
			protectedPaths: []string{"/admin/*"},
			testPath:       "/public",
			want:           false,
		},
		{
			name:           "multiple patterns - match first",
			protectedPaths: []string{"/admin/*", "/api/*"},
			testPath:       "/admin/users",
			want:           true,
		},
		{
			name:           "multiple patterns - match second",
			protectedPaths: []string{"/admin/*", "/api/*"},
			testPath:       "/api/v1/users",
			want:           true,
		},
		{
			name:           "multiple patterns - no match",
			protectedPaths: []string{"/admin/*", "/api/*"},
			testPath:       "/public",
			want:           false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			validator, _, _ := createTestValidator(t, tt.protectedPaths)
			got := validator.IsPathProtected(tt.testPath)
			if got != tt.want {
				t.Errorf("IsPathProtected(%v) = %v, want %v", tt.testPath, got, tt.want)
			}
		})
	}
}

func TestMatchPath(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		path    string
		want    bool
	}{
		{
			name:    "exact match",
			pattern: "/admin",
			path:    "/admin",
			want:    true,
		},
		{
			name:    "exact match - different",
			pattern: "/admin",
			path:    "/public",
			want:    false,
		},
		{
			name:    "wildcard - match",
			pattern: "/admin/*",
			path:    "/admin/users",
			want:    true,
		},
		{
			name:    "wildcard - no match",
			pattern: "/admin/*",
			path:    "/public/users",
			want:    false,
		},
		{
			name:    "wildcard - base path",
			pattern: "/admin/*",
			path:    "/admin",
			want:    true,
		},
		{
			name:    "wildcard - deep path",
			pattern: "/admin/*",
			path:    "/admin/users/123/edit",
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := matchPath(tt.pattern, tt.path)
			if got != tt.want {
				t.Errorf("matchPath(%v, %v) = %v, want %v", tt.pattern, tt.path, got, tt.want)
			}
		})
	}
}

func TestSessionValidator_ValidateAndEnrich(t *testing.T) {
	validator, storage, sessionManager := createTestValidator(t, nil)

	// Create session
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

	// Create request with cookies
	req := httptest.NewRequest("GET", "/", nil)
	for _, cookie := range w.Result().Cookies() {
		req.AddCookie(cookie)
	}

	// Validate and enrich
	enrichedReq, retrievedSession, err := validator.ValidateAndEnrich(context.Background(), req)
	if err != nil {
		t.Fatalf("ValidateAndEnrich() error = %v", err)
	}

	// Check session
	if retrievedSession == nil {
		t.Fatal("ValidateAndEnrich() returned nil session")
	}
	if retrievedSession.UserID != session.UserID {
		t.Errorf("UserID = %v, want %v", retrievedSession.UserID, session.UserID)
	}

	// Check enriched request context
	if sessionFromCtx, ok := GetSessionFromContext(enrichedReq.Context()); !ok {
		t.Error("Session not found in context")
	} else if sessionFromCtx.UserID != session.UserID {
		t.Errorf("Context session UserID = %v, want %v", sessionFromCtx.UserID, session.UserID)
	}

	if userID, ok := GetUserIDFromContext(enrichedReq.Context()); !ok {
		t.Error("UserID not found in context")
	} else if userID != session.UserID {
		t.Errorf("Context UserID = %v, want %v", userID, session.UserID)
	}

	if userName, ok := GetUserNameFromContext(enrichedReq.Context()); !ok {
		t.Error("UserName not found in context")
	} else if userName != session.Name {
		t.Errorf("Context UserName = %v, want %v", userName, session.Name)
	}

	if userEmail, ok := GetUserEmailFromContext(enrichedReq.Context()); !ok {
		t.Error("UserEmail not found in context")
	} else if userEmail != session.Email {
		t.Errorf("Context UserEmail = %v, want %v", userEmail, session.Email)
	}

	// Check enriched request headers
	if enrichedReq.Header.Get("X-Auth-User-ID") != session.UserID {
		t.Errorf("X-Auth-User-ID header = %v, want %v", enrichedReq.Header.Get("X-Auth-User-ID"), session.UserID)
	}
	if enrichedReq.Header.Get("X-Auth-User-Name") != session.Name {
		t.Errorf("X-Auth-User-Name header = %v, want %v", enrichedReq.Header.Get("X-Auth-User-Name"), session.Name)
	}
	if enrichedReq.Header.Get("X-Auth-User-Email") != session.Email {
		t.Errorf("X-Auth-User-Email header = %v, want %v", enrichedReq.Header.Get("X-Auth-User-Email"), session.Email)
	}
}

func TestGetSessionFromContext(t *testing.T) {
	session := &Session{
		ID:     "session123",
		UserID: "user123",
		Name:   "Test User",
	}

	ctx := context.WithValue(context.Background(), "session", session)

	retrievedSession, ok := GetSessionFromContext(ctx)
	if !ok {
		t.Fatal("GetSessionFromContext() failed")
	}

	if retrievedSession.ID != session.ID {
		t.Errorf("ID = %v, want %v", retrievedSession.ID, session.ID)
	}
}

func TestGetUserIDFromContext(t *testing.T) {
	ctx := context.WithValue(context.Background(), "user_id", "user123")

	userID, ok := GetUserIDFromContext(ctx)
	if !ok {
		t.Fatal("GetUserIDFromContext() failed")
	}

	if userID != "user123" {
		t.Errorf("UserID = %v, want user123", userID)
	}
}

func TestGetUserNameFromContext(t *testing.T) {
	ctx := context.WithValue(context.Background(), "user_name", "Test User")

	userName, ok := GetUserNameFromContext(ctx)
	if !ok {
		t.Fatal("GetUserNameFromContext() failed")
	}

	if userName != "Test User" {
		t.Errorf("UserName = %v, want Test User", userName)
	}
}

func TestGetUserEmailFromContext(t *testing.T) {
	ctx := context.WithValue(context.Background(), "user_email", "test@example.com")

	userEmail, ok := GetUserEmailFromContext(ctx)
	if !ok {
		t.Fatal("GetUserEmailFromContext() failed")
	}

	if userEmail != "test@example.com" {
		t.Errorf("UserEmail = %v, want test@example.com", userEmail)
	}
}

func TestGetFromContext_NotFound(t *testing.T) {
	ctx := context.Background()

	if _, ok := GetSessionFromContext(ctx); ok {
		t.Error("GetSessionFromContext() should fail with empty context")
	}

	if _, ok := GetUserIDFromContext(ctx); ok {
		t.Error("GetUserIDFromContext() should fail with empty context")
	}

	if _, ok := GetUserNameFromContext(ctx); ok {
		t.Error("GetUserNameFromContext() should fail with empty context")
	}

	if _, ok := GetUserEmailFromContext(ctx); ok {
		t.Error("GetUserEmailFromContext() should fail with empty context")
	}
}
