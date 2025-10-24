# Caddy Feishu OAuth2

[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![Caddy Version](https://img.shields.io/badge/Caddy-2.x-1F88C0?style=flat&logo=caddy)](https://caddyserver.com/)
[![Test Coverage](https://img.shields.io/badge/coverage-44.2%25-yellow)](https://github.com/ipfans/caddy-feishu-oauth2)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A Caddy HTTP server plugin that implements OAuth2 authentication using Feishu (Lark), with enterprise-grade SSO (Single Sign-On) support across multiple subdomains.

## ✨ Features

- 🔐 **Enterprise SSO** - Centralized authentication service for multiple subdomains
- 🍪 **Flexible Storage** - Support for Cookie, Redis, and Hybrid session storage modes
- 🔒 **Security First** - AES-256-GCM encryption, HMAC-SHA256 signing, CSRF protection
- 🎯 **Granular Control** - Protect specific paths or entire domains
- ⚡ **High Performance** - Connection pooling, efficient session management
- 🧪 **Well Tested** - 75+ test cases with 44.2% code coverage
- 📝 **Easy Configuration** - Simple Caddyfile syntax with global config support

## 📋 Table of Contents

- [Installation](#installation)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
  - [Authentication Service](#authentication-service)
  - [Protected Services](#protected-services)
  - [Storage Modes](#storage-modes)
- [Architecture](#architecture)
- [Development](#development)
- [Testing](#testing)
- [Contributing](#contributing)
- [License](#license)

## 🚀 Installation

### Prerequisites

- Go 1.21 or higher
- Caddy 2.x
- [xcaddy](https://github.com/caddyserver/xcaddy) for building

### Build with xcaddy

```bash
# Install xcaddy
go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest

# Build Caddy with this plugin
xcaddy build --with github.com/ipfans/caddy-feishu-oauth2

# Or build from local source
xcaddy build --with github.com/ipfans/caddy-feishu-oauth2=.
```

### From Source

```bash
git clone https://github.com/ipfans/caddy-feishu-oauth2.git
cd caddy-feishu-oauth2

# Build the project
go build

# Or using Task
task build
```

## 🎯 Quick Start

### 1. Generate Encryption Key

```bash
# Generate a 32-byte encryption key
openssl rand -base64 32
```

### 2. Set Environment Variables

```bash
export FEISHU_APP_ID="your_app_id"
export FEISHU_APP_SECRET="your_app_secret"
export SESSION_ENCRYPTION_KEY="your_generated_key"
```

### 3. Create Caddyfile

```caddyfile
# Authentication service
auth.example.com {
    feishu_oauth2 {
        app_id {$FEISHU_APP_ID}
        app_secret {$FEISHU_APP_SECRET}
        encryption_key {$SESSION_ENCRYPTION_KEY}

        mode auth_service
        callback_url https://auth.example.com/oauth2/callback

        cookie_name feishu_sso
        cookie_domain .example.com
        cookie_expiration 24h
        storage_mode cookie
    }

    respond "Authentication Service"
}

# Protected application
app.example.com {
    feishu_oauth2 {
        app_id {$FEISHU_APP_ID}
        app_secret {$FEISHU_APP_SECRET}
        encryption_key {$SESSION_ENCRYPTION_KEY}

        mode protected_service
        auth_service_url https://auth.example.com

        cookie_name feishu_sso
        cookie_domain .example.com
    }

    reverse_proxy localhost:8080
}
```

### 4. Run Caddy

```bash
./caddy run --config Caddyfile
```

## ⚙️ Configuration

### Authentication Service

The authentication service handles the complete OAuth2 flow with Feishu.

```caddyfile
auth.example.com {
    feishu_oauth2 {
        # Required: Feishu app credentials
        app_id {$FEISHU_APP_ID}
        app_secret {$FEISHU_APP_SECRET}
        encryption_key {$SESSION_ENCRYPTION_KEY}

        # Service mode
        mode auth_service

        # OAuth2 callback URL
        callback_url https://auth.example.com/oauth2/callback

        # Optional: Cookie settings
        cookie_name feishu_sso
        cookie_domain .example.com
        cookie_expiration 24h

        # Optional: Storage mode (cookie, redis, hybrid)
        storage_mode cookie

        # Optional: Custom error page
        error_page "Authentication failed. Please try again."

        # Optional: Show error details (for debugging)
        show_error_details false
    }
}
```

### Protected Services

Protected services validate existing sessions and redirect to auth service when needed.

```caddyfile
app.example.com {
    feishu_oauth2 {
        # Required: Same credentials as auth service
        app_id {$FEISHU_APP_ID}
        app_secret {$FEISHU_APP_SECRET}
        encryption_key {$SESSION_ENCRYPTION_KEY}

        # Service mode
        mode protected_service

        # Auth service URL
        auth_service_url https://auth.example.com

        # Cookie settings (must match auth service)
        cookie_name feishu_sso
        cookie_domain .example.com

        # Optional: Protect only specific paths
        protected_paths /admin/* /api/*
    }

    reverse_proxy localhost:8080
}
```

### Storage Modes

#### Cookie-Only Mode (Simple)

Best for: Small deployments, same parent domain

```caddyfile
storage_mode cookie
cookie_domain .example.com
cookie_expiration 8h
```

**Pros:**

- ✅ No external dependencies
- ✅ Simple setup
- ✅ Fast

**Cons:**

- ❌ Limited to 4KB
- ❌ Same parent domain only

#### Redis Mode (Scalable)

Best for: Large deployments, cross-domain SSO

```caddyfile
storage_mode redis
redis_url redis://localhost:6379/0
redis_pool_size 10
cookie_domain .example.com
```

**Pros:**

- ✅ No size limit
- ✅ Cross-domain capable
- ✅ Easy session invalidation
- ✅ Supports clustering

**Cons:**

- ❌ Requires Redis
- ❌ Additional latency

#### Hybrid Mode (Best of Both)

Best for: High availability, graceful degradation

```caddyfile
storage_mode hybrid
redis_url redis://localhost:6379/0
redis_pool_size 10
cookie_domain .example.com
```

**Features:**

- ✅ Fast validation (cookie signature)
- ✅ Full data in Redis
- ✅ Graceful fallback

### Complete Multi-Subdomain Example

```caddyfile
# Global configuration
(feishu_sso) {
    app_id {$FEISHU_APP_ID}
    app_secret {$FEISHU_APP_SECRET}
    encryption_key {$SESSION_ENCRYPTION_KEY}
    cookie_name feishu_sso
    cookie_domain .example.com
    cookie_expiration 24h
    storage_mode hybrid
    redis_url redis://localhost:6379/0
    redis_pool_size 10
}

# Authentication service
auth.example.com {
    feishu_oauth2 {
        import feishu_sso
        mode auth_service
        callback_url https://auth.example.com/oauth2/callback
    }
    respond "Auth Service"
}

# App 1
app1.example.com {
    feishu_oauth2 {
        import feishu_sso
        mode protected_service
        auth_service_url https://auth.example.com
    }
    reverse_proxy localhost:8081
}

# App 2 - Only protect specific paths
app2.example.com {
    feishu_oauth2 {
        import feishu_sso
        mode protected_service
        auth_service_url https://auth.example.com
        protected_paths /admin/* /api/*
    }
    reverse_proxy localhost:8082
}

# Dashboard
dashboard.example.com {
    feishu_oauth2 {
        import feishu_sso
        mode protected_service
        auth_service_url https://auth.example.com
        error_page "Please authenticate to access the dashboard."
    }
    reverse_proxy localhost:8083
}
```

## 🏗️ Architecture

### SSO Workflow

```
┌─────────────┐
│    User     │
└──────┬──────┘
       │ 1. Access app1.example.com/dashboard
       ▼
┌─────────────────────────────────────┐
│   app1.example.com (Protected)      │
│   - Check SSO session               │
│   - No valid session found          │
└──────┬──────────────────────────────┘
       │ 2. Redirect to auth service
       ▼
┌─────────────────────────────────────┐
│   auth.example.com (Auth Service)   │
│   - Check existing session          │
│   - No session found                │
└──────┬──────────────────────────────┘
       │ 3. Redirect to Feishu
       ▼
┌─────────────────────────────────────┐
│        Feishu OAuth2                │
│   - User authenticates              │
└──────┬──────────────────────────────┘
       │ 4. Callback with code
       ▼
┌─────────────────────────────────────┐
│   auth.example.com (Auth Service)   │
│   - Exchange code for token         │
│   - Get user info                   │
│   - Create signed session           │
│   - Store in cookie/Redis           │
└──────┬──────────────────────────────┘
       │ 5. Redirect to original URL
       ▼
┌─────────────────────────────────────┐
│   app1.example.com/dashboard        │
│   - Validate SSO session            │
│   - Grant access                    │
└─────────────────────────────────────┘
```

### Key Components

- **OAuth Client** - Handles Feishu OAuth2 flow
- **Session Manager** - Creates, encrypts, and validates sessions
- **Storage Layer** - Cookie/Redis/Hybrid storage backends
- **SSO Coordinator** - Routes requests based on service mode
- **Session Validator** - Validates sessions on protected services
- **Crypto Manager** - AES-256-GCM encryption, HMAC-SHA256 signing

## 🛠️ Development

### Setup

```bash
# Clone the repository
git clone https://github.com/ipfans/caddy-feishu-oauth2.git
cd caddy-feishu-oauth2

# Install Task (optional but recommended)
brew install go-task/tap/go-task

# Install dependencies
go mod download
# or
task deps
```

### Common Commands

```bash
# Show all available tasks
task

# Development workflow
task dev              # Format + test
task check            # Full checks (fmt + vet + lint + test)

# Build
task build            # Build project
task build:caddy      # Build Caddy with plugin

# Testing
task test             # Run tests
task test:verbose     # Verbose output
task test:coverage    # Show coverage
task test:cov-html    # Generate HTML coverage report

# Code quality
task fmt              # Format code
task vet              # Run go vet
task lint             # Run golangci-lint

# Utilities
task clean            # Clean artifacts
task doctor           # Check environment
task info             # Show project info
```

### Project Structure

```
.
├── feishu.go              # Main plugin & Caddy integration
├── config.go              # Configuration structures
├── sso.go                 # SSO coordinator
├── oauth.go               # OAuth2 client
├── session.go             # Session management
├── storage.go             # Storage interface
├── storage_cookie.go      # Cookie storage
├── storage_redis.go       # Redis storage
├── storage_hybrid.go      # Hybrid storage
├── crypto.go              # Encryption & signing
├── validator.go           # Session validation
├── redirect.go            # URL handling
├── errors.go              # Error handling
├── *_test.go              # Test files
├── Taskfile.yml           # Task definitions
└── CLAUDE.md              # Development guide
```

## 🧪 Testing

### Run Tests

```bash
# All tests
go test ./...
task test

# With coverage
go test -cover ./...
task test:coverage

# Generate HTML coverage report
task test:cov-html
```

## 🤝 Contributing

Contributions are welcome! Please follow these steps:

1. **Fork** the repository
2. **Create** a feature branch (`git checkout -b feature/amazing-feature`)
3. **Make** your changes
4. **Run** tests and checks (`task check`)
5. **Commit** your changes (`git commit -m 'Add amazing feature'`)
6. **Push** to the branch (`git push origin feature/amazing-feature`)
7. **Open** a Pull Request

### Development Guidelines

- Write tests for new features
- Follow Go code style (`task fmt`)
- Ensure all tests pass (`task test`)
- Run linters (`task lint`)
- Update documentation as needed

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Issues & Discussions

- 🐛 [Issue Tracker](https://github.com/ipfans/caddy-feishu-oauth2/issues)
- 💬 [Discussions](https://github.com/ipfans/caddy-feishu-oauth2/discussions)
