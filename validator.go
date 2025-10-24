package feishu_oauth2

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"go.uber.org/zap"
)

// SessionValidator validates sessions for protected services
type SessionValidator struct {
	storage        SessionStorage
	errorHandler   *ErrorHandler
	protectedPaths []string // Paths that require authentication
	logger         *zap.Logger
}

// NewSessionValidator creates a new SessionValidator
func NewSessionValidator(storage SessionStorage, errorHandler *ErrorHandler, protectedPaths []string, logger *zap.Logger) *SessionValidator {
	if logger == nil {
		logger = zap.NewNop()
	}

	return &SessionValidator{
		storage:        storage,
		errorHandler:   errorHandler,
		protectedPaths: protectedPaths,
		logger:         logger,
	}
}

// ValidateSession validates a session from the request
func (sv *SessionValidator) ValidateSession(ctx context.Context, r *http.Request) (*Session, error) {
	session, err := sv.storage.GetSession(ctx, r)
	if err != nil {
		sv.logger.Debug("failed to get session",
			zap.Error(err),
			zap.String("path", r.URL.Path),
		)
		return nil, fmt.Errorf("failed to get session: %w", err)
	}

	if session == nil {
		return nil, fmt.Errorf("no session found")
	}

	// Check if session is expired
	if session.IsExpired() {
		sv.logger.Debug("session expired",
			zap.String("session_id", session.ID),
			zap.String("user_id", session.UserID),
		)
		return nil, fmt.Errorf("session expired")
	}

	sv.logger.Debug("session validated",
		zap.String("session_id", session.ID),
		zap.String("user_id", session.UserID),
		zap.String("path", r.URL.Path),
	)

	return session, nil
}

// IsPathProtected checks if a path requires authentication
func (sv *SessionValidator) IsPathProtected(path string) bool {
	// If no protected paths are specified, all paths are protected
	if len(sv.protectedPaths) == 0 {
		return true
	}

	for _, pattern := range sv.protectedPaths {
		if matchPath(pattern, path) {
			return true
		}
	}

	return false
}

// matchPath matches a path pattern against a path
// Supports wildcards: /admin/* matches /admin/anything
func matchPath(pattern, path string) bool {
	// Exact match
	if pattern == path {
		return true
	}

	// Wildcard match
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		if strings.HasPrefix(path, prefix+"/") || path == prefix {
			return true
		}
	}

	return false
}

// ValidateAndEnrich validates session and enriches request with user info
func (sv *SessionValidator) ValidateAndEnrich(ctx context.Context, r *http.Request) (*http.Request, *Session, error) {
	session, err := sv.ValidateSession(ctx, r)
	if err != nil {
		return r, nil, err
	}

	// Add session info to request context
	ctx = context.WithValue(r.Context(), "session", session)
	ctx = context.WithValue(ctx, "user_id", session.UserID)
	ctx = context.WithValue(ctx, "user_name", session.Name)
	ctx = context.WithValue(ctx, "user_email", session.Email)

	// Add user info to request headers (for upstream services)
	r.Header.Set("X-Auth-User-ID", session.UserID)
	r.Header.Set("X-Auth-User-Name", session.Name)
	r.Header.Set("X-Auth-User-Email", session.Email)

	return r.WithContext(ctx), session, nil
}

// RequireAuth is middleware that requires authentication
func (sv *SessionValidator) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Check if path is protected
		if !sv.IsPathProtected(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		// Validate session
		enrichedReq, session, err := sv.ValidateAndEnrich(r.Context(), r)
		if err != nil {
			sv.logger.Debug("authentication required",
				zap.Error(err),
				zap.String("path", r.URL.Path),
			)
			sv.errorHandler.HandleInvalidSession(w, r, err)
			return
		}

		sv.logger.Debug("request authenticated",
			zap.String("user_id", session.UserID),
			zap.String("path", r.URL.Path),
		)

		// Continue with enriched request
		next.ServeHTTP(w, enrichedReq)
	})
}

// GetSessionFromContext retrieves session from request context
func GetSessionFromContext(ctx context.Context) (*Session, bool) {
	session, ok := ctx.Value("session").(*Session)
	return session, ok
}

// GetUserIDFromContext retrieves user ID from request context
func GetUserIDFromContext(ctx context.Context) (string, bool) {
	userID, ok := ctx.Value("user_id").(string)
	return userID, ok
}

// GetUserNameFromContext retrieves user name from request context
func GetUserNameFromContext(ctx context.Context) (string, bool) {
	userName, ok := ctx.Value("user_name").(string)
	return userName, ok
}

// GetUserEmailFromContext retrieves user email from request context
func GetUserEmailFromContext(ctx context.Context) (string, bool) {
	userEmail, ok := ctx.Value("user_email").(string)
	return userEmail, ok
}
