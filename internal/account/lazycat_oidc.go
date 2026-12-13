package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/auth"
)

const (
	lazycatOIDCRedirectPath  = "/api/lazycat/oidc/callback"
	lazycatOIDCStateCookie   = "workavera_lazycat_oidc_state"
	lazycatSessionStoreKey   = "workavera_lazycat_auth"
	lazycatLocalEmailDomain  = "lazycat.local"
	lazycatUserNameMaxLength = 100
	lazycatEmailLocalMaxBase = 48
)

var lazycatOIDCScopes = []string{"openid", "email", "profile"}

type lazycatOIDCConfig struct {
	ClientID     string
	ClientSecret string
	AuthURL      string
	TokenURL     string
	UserInfoURL  string
	RedirectPath string
}

type lazycatConfigResponse struct {
	Enabled              bool   `json:"enabled"`
	PasswordLoginEnabled bool   `json:"passwordLoginEnabled"`
	LoginURL             string `json:"loginUrl,omitempty"`
}

type lazycatUserProfile struct {
	Email string
	Name  string
}

type lazycatSessionPayload struct {
	Token  string `json:"token"`
	Record any    `json:"record"`
}

func registerLazycatOIDC(app core.App) {
	app.OnServe().BindFunc(func(event *core.ServeEvent) error {
		group := event.Router.Group("/api/lazycat/oidc")
		group.GET("/config", getLazycatOIDCConfig)
		group.GET("/callback", handleLazycatOIDCCallback)
		return event.Next()
	})
}

func getLazycatOIDCConfig(event *core.RequestEvent) error {
	config, enabled := lazycatOIDCConfigFromEnv(os.Getenv)
	if !enabled {
		return event.JSON(http.StatusOK, lazycatConfigResponse{
			Enabled:              false,
			PasswordLoginEnabled: true,
		})
	}

	state, err := randomURLToken(32)
	if err != nil {
		return event.InternalServerError("Failed to initialize Lazycat login.", err)
	}

	origin := externalOrigin(event.Request)
	loginURL, err := config.buildLoginURL(origin, state)
	if err != nil {
		return event.InternalServerError("Failed to initialize Lazycat login.", err)
	}

	event.SetCookie(&http.Cookie{
		Name:     lazycatOIDCStateCookie,
		Value:    state,
		Path:     lazycatOIDCRedirectPath,
		MaxAge:   int((5 * time.Minute).Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   strings.HasPrefix(origin, "https://"),
	})

	return event.JSON(http.StatusOK, lazycatConfigResponse{
		Enabled:              true,
		PasswordLoginEnabled: false,
		LoginURL:             loginURL,
	})
}

func handleLazycatOIDCCallback(event *core.RequestEvent) error {
	config, enabled := lazycatOIDCConfigFromEnv(os.Getenv)
	if !enabled {
		return event.NotFoundError("Lazycat OIDC is not configured.", nil)
	}

	if errMessage := strings.TrimSpace(event.Request.URL.Query().Get("error")); errMessage != "" {
		description := strings.TrimSpace(event.Request.URL.Query().Get("error_description"))
		if description != "" {
			errMessage += ": " + description
		}
		return event.BadRequestError("Lazycat login was rejected.", errors.New(errMessage))
	}

	if err := validateLazycatOIDCState(event); err != nil {
		return event.BadRequestError("Invalid Lazycat login state.", err)
	}

	code := strings.TrimSpace(event.Request.URL.Query().Get("code"))
	if code == "" {
		return event.BadRequestError("Missing Lazycat authorization code.", nil)
	}

	provider := config.provider(event.Request.Context(), externalOrigin(event.Request))
	token, err := provider.FetchToken(code)
	if err != nil {
		return event.BadRequestError("Failed to exchange Lazycat authorization code.", err)
	}

	authUser, err := provider.FetchAuthUser(token)
	if err != nil {
		return event.BadRequestError("Failed to fetch Lazycat user profile.", err)
	}

	record, err := findOrCreateLazycatUser(event.App, authUser)
	if err != nil {
		return event.InternalServerError("Failed to sign in with Lazycat.", err)
	}
	if record.GetBool("deactivated") {
		return event.ForbiddenError("This account has been deactivated.", nil)
	}

	authToken, err := record.NewAuthToken()
	if err != nil {
		return event.InternalServerError("Failed to create auth token.", err)
	}
	record.IgnoreEmailVisibility(true)

	html, err := lazycatSessionRedirectHTML(lazycatSessionPayload{
		Token:  authToken,
		Record: record,
	}, "/dashboard")
	if err != nil {
		return event.InternalServerError("Failed to complete Lazycat login.", err)
	}

	return event.HTML(http.StatusOK, html)
}

func lazycatOIDCConfigFromEnv(getenv func(string) string) (lazycatOIDCConfig, bool) {
	config := lazycatOIDCConfig{
		ClientID:     strings.TrimSpace(getenv("LAZYCAT_AUTH_OIDC_CLIENT_ID")),
		ClientSecret: strings.TrimSpace(getenv("LAZYCAT_AUTH_OIDC_CLIENT_SECRET")),
		AuthURL:      strings.TrimSpace(getenv("LAZYCAT_AUTH_OIDC_AUTH_URI")),
		TokenURL:     strings.TrimSpace(getenv("LAZYCAT_AUTH_OIDC_TOKEN_URI")),
		UserInfoURL:  strings.TrimSpace(getenv("LAZYCAT_AUTH_OIDC_USERINFO_URI")),
		RedirectPath: lazycatOIDCRedirectPath,
	}

	enabled := config.ClientID != "" &&
		config.ClientSecret != "" &&
		config.AuthURL != "" &&
		config.TokenURL != "" &&
		config.UserInfoURL != ""

	return config, enabled
}

func (config lazycatOIDCConfig) buildLoginURL(origin, state string) (string, error) {
	if _, err := url.ParseRequestURI(config.AuthURL); err != nil {
		return "", err
	}

	provider := config.provider(context.Background(), origin)
	return provider.BuildAuthURL(state), nil
}

func (config lazycatOIDCConfig) provider(ctx context.Context, origin string) auth.Provider {
	provider := auth.NewOIDCProvider()
	provider.SetContext(ctx)
	provider.SetClientId(config.ClientID)
	provider.SetClientSecret(config.ClientSecret)
	provider.SetAuthURL(config.AuthURL)
	provider.SetTokenURL(config.TokenURL)
	provider.SetUserInfoURL(config.UserInfoURL)
	provider.SetRedirectURL(strings.TrimRight(origin, "/") + config.RedirectPath)
	provider.SetScopes(lazycatOIDCScopes)
	provider.SetPKCE(false)
	return provider
}

func externalOrigin(request *http.Request) string {
	proto := firstForwardedValue(request.Header.Get("X-Forwarded-Proto"))
	if proto == "" {
		if strings.EqualFold(request.Header.Get("X-Forwarded-Ssl"), "on") || request.TLS != nil {
			proto = "https"
		} else {
			proto = "http"
		}
	}

	host := firstForwardedValue(request.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = request.Host
	}

	return proto + "://" + host
}

func firstForwardedValue(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if index := strings.IndexByte(value, ','); index >= 0 {
		value = value[:index]
	}
	return strings.TrimSpace(value)
}

func validateLazycatOIDCState(event *core.RequestEvent) error {
	event.SetCookie(&http.Cookie{
		Name:     lazycatOIDCStateCookie,
		Value:    "",
		Path:     lazycatOIDCRedirectPath,
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   strings.HasPrefix(externalOrigin(event.Request), "https://"),
	})

	state := strings.TrimSpace(event.Request.URL.Query().Get("state"))
	cookie, err := event.Request.Cookie(lazycatOIDCStateCookie)
	if err != nil {
		return fmt.Errorf("missing state cookie: %w", err)
	}
	if state == "" {
		return errors.New("missing state parameter")
	}
	if subtle.ConstantTimeCompare([]byte(state), []byte(cookie.Value)) != 1 {
		return errors.New("state mismatch")
	}
	return nil
}

func lazycatProfileFromAuthUser(user *auth.AuthUser) (lazycatUserProfile, error) {
	if user == nil || strings.TrimSpace(user.Id) == "" {
		return lazycatUserProfile{}, errors.New("Lazycat user profile is missing a subject")
	}

	name := strings.TrimSpace(user.Name)
	if name == "" {
		name = strings.TrimSpace(user.Username)
	}
	if name == "" {
		name = strings.TrimSpace(user.Email)
	}
	if name == "" {
		name = strings.TrimSpace(user.Id)
	}

	return lazycatUserProfile{
		Email: lazycatEmailForSubject(user.Id),
		Name:  boundedLazycatDisplayName(name),
	}, nil
}

func lazycatEmailForSubject(subject string) string {
	local := sanitizedEmailLocalPart(subject)
	if local == "" {
		local = "user"
	}
	if len(local) > lazycatEmailLocalMaxBase {
		local = strings.Trim(local[:lazycatEmailLocalMaxBase], ".-_")
		if local == "" {
			local = "user"
		}
	}

	return local + "-" + shortHash(subject) + "@" + lazycatLocalEmailDomain
}

func boundedLazycatDisplayName(value string) string {
	runes := []rune(strings.TrimSpace(value))
	if len(runes) > lazycatUserNameMaxLength {
		runes = runes[:lazycatUserNameMaxLength]
	}
	return string(runes)
}

func sanitizedEmailLocalPart(value string) string {
	normalized := strings.ToLower(strings.TrimSpace(value))
	var builder strings.Builder
	builder.Grow(len(normalized))
	for _, r := range normalized {
		switch {
		case r >= 'a' && r <= 'z':
			builder.WriteRune(r)
		case r >= '0' && r <= '9':
			builder.WriteRune(r)
		case r == '.' || r == '_' || r == '-':
			builder.WriteRune(r)
		default:
			builder.WriteByte('-')
		}
	}

	return strings.Trim(builder.String(), ".-_")
}

func shortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:12]
}

func findOrCreateLazycatUser(app core.App, authUser *auth.AuthUser) (*core.Record, error) {
	profile, err := lazycatProfileFromAuthUser(authUser)
	if err != nil {
		return nil, err
	}

	record, err := app.FindAuthRecordByEmail(usersCollection, profile.Email)
	if err == nil {
		if strings.TrimSpace(record.GetString("name")) == "" {
			record.Set("name", profile.Name)
			if err := app.Save(record); err != nil {
				return nil, err
			}
		}
		return record, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	users, err := app.FindCollectionByNameOrId(usersCollection)
	if err != nil {
		return nil, err
	}
	password, err := randomURLToken(32)
	if err != nil {
		return nil, err
	}

	record = core.NewRecord(users)
	record.SetEmail(profile.Email)
	record.SetPassword(password)
	record.SetVerified(true)
	record.SetEmailVisibility(true)
	record.Set("name", profile.Name)
	if err := app.Save(record); err != nil {
		return nil, err
	}
	return record, nil
}

func lazycatSessionRedirectHTML(payload lazycatSessionPayload, redirectPath string) (string, error) {
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	redirectJSON, err := json.Marshal(redirectPath)
	if err != nil {
		return "", err
	}

	return `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Signing in</title></head>
<body>
<script>
sessionStorage.setItem("` + lazycatSessionStoreKey + `", JSON.stringify(` + string(payloadJSON) + `));
window.location.replace(` + string(redirectJSON) + `);
</script>
</body>
</html>`, nil
}

func randomURLToken(bytesLen int) (string, error) {
	data := make([]byte, bytesLen)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}
