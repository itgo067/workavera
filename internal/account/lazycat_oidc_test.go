package account

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tests"
	"github.com/pocketbase/pocketbase/tools/auth"

	_ "github.com/xusenlin/workavera/migrations"
)

func TestLazycatOIDCConfigFromEnvRequiresInjectedValues(t *testing.T) {
	values := map[string]string{
		"LAZYCAT_AUTH_OIDC_CLIENT_ID":     "client-id",
		"LAZYCAT_AUTH_OIDC_CLIENT_SECRET": "client-secret",
		"LAZYCAT_AUTH_OIDC_AUTH_URI":      "https://box.example/sys/oauth/auth",
		"LAZYCAT_AUTH_OIDC_TOKEN_URI":     "https://box.example/sys/oauth/token",
		"LAZYCAT_AUTH_OIDC_USERINFO_URI":  "https://box.example/sys/oauth/userinfo",
	}

	config, enabled := lazycatOIDCConfigFromEnv(func(key string) string {
		return values[key]
	})
	if !enabled {
		t.Fatal("expected Lazycat OIDC to be enabled when all values are present")
	}
	if config.ClientID != "client-id" || config.RedirectPath != lazycatOIDCRedirectPath {
		t.Fatalf("unexpected config: %#v", config)
	}

	delete(values, "LAZYCAT_AUTH_OIDC_CLIENT_SECRET")
	_, enabled = lazycatOIDCConfigFromEnv(func(key string) string {
		return values[key]
	})
	if enabled {
		t.Fatal("expected Lazycat OIDC to be disabled when a required value is missing")
	}
}

func TestBuildLazycatLoginURLUsesExternalOriginAndState(t *testing.T) {
	config := lazycatOIDCConfig{
		ClientID:     "client-id",
		ClientSecret: "client-secret",
		AuthURL:      "https://box.example/sys/oauth/auth",
		TokenURL:     "https://box.example/sys/oauth/token",
		UserInfoURL:  "https://box.example/sys/oauth/userinfo",
		RedirectPath: lazycatOIDCRedirectPath,
	}

	loginURL, err := config.buildLoginURL("https://workavera.example", "state-token")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scheme != "https" || parsed.Host != "box.example" || parsed.Path != "/sys/oauth/auth" {
		t.Fatalf("unexpected auth endpoint: %s", loginURL)
	}
	query := parsed.Query()
	if query.Get("response_type") != "code" {
		t.Fatalf("expected response_type code, got %q", query.Get("response_type"))
	}
	if query.Get("client_id") != "client-id" {
		t.Fatalf("unexpected client_id: %q", query.Get("client_id"))
	}
	if query.Get("redirect_uri") != "https://workavera.example/api/lazycat/oidc/callback" {
		t.Fatalf("unexpected redirect_uri: %q", query.Get("redirect_uri"))
	}
	if query.Get("state") != "state-token" {
		t.Fatalf("unexpected state: %q", query.Get("state"))
	}
	for _, scope := range []string{"openid", "email", "profile"} {
		if !strings.Contains(query.Get("scope"), scope) {
			t.Fatalf("scope %q missing from %q", scope, query.Get("scope"))
		}
	}
}

func TestExternalOriginHonorsForwardedHeaders(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://internal:8090/api/lazycat/oidc/config", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Host", "workavera.mint.heiyu.space")

	if got := externalOrigin(request); got != "https://workavera.mint.heiyu.space" {
		t.Fatalf("unexpected origin: %q", got)
	}
}

func TestLazycatProfileFromAuthUserUsesStableSyntheticEmail(t *testing.T) {
	profile, err := lazycatProfileFromAuthUser(&auth.AuthUser{
		Id:       "Owner.User",
		Name:     "Alice Smith",
		Username: "alice",
		Email:    "alice@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if profile.Email != "owner.user-"+shortHash("Owner.User")+"@lazycat.local" {
		t.Fatalf("unexpected email: %q", profile.Email)
	}
	if profile.Name != "Alice Smith" {
		t.Fatalf("unexpected name: %q", profile.Name)
	}
}

func TestLazycatEmailForSubjectAvoidsSanitizedCollisions(t *testing.T) {
	first := lazycatEmailForSubject("a+b")
	second := lazycatEmailForSubject("a b")

	if first == second {
		t.Fatalf("distinct subjects mapped to the same email: %q", first)
	}
	if !strings.Contains(first, shortHash("a+b")) {
		t.Fatalf("first email should include the subject hash: %q", first)
	}
	if !strings.Contains(second, shortHash("a b")) {
		t.Fatalf("second email should include the subject hash: %q", second)
	}
}

func TestLazycatProfileFromAuthUserBoundsDisplayName(t *testing.T) {
	profile, err := lazycatProfileFromAuthUser(&auth.AuthUser{
		Id:   "owner",
		Name: strings.Repeat("A", 150),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(profile.Name) != 100 {
		t.Fatalf("expected bounded display name length %d, got %d", 100, len(profile.Name))
	}
}

func TestLazycatSessionRedirectHTMLEscapesPayload(t *testing.T) {
	html, err := lazycatSessionRedirectHTML(lazycatSessionPayload{
		Token: `token</script><script>alert(1)</script>`,
		Record: map[string]any{
			"id":    "user-id",
			"email": "owner.user@lazycat.local",
			"name":  `Alice </script>`,
		},
	}, "/dashboard")
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(html, `sessionStorage.setItem("workavera_lazycat_auth"`) {
		t.Fatalf("expected session storage handoff script, got %s", html)
	}
	if !strings.Contains(html, `window.location.replace("/dashboard")`) {
		t.Fatalf("expected dashboard redirect, got %s", html)
	}
	if strings.Contains(html, `</script><script>alert`) {
		t.Fatalf("payload was not safely escaped: %s", html)
	}
}

func TestLazycatOIDCConfigAllowsPasswordLoginWhenOIDCIsMissing(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	handler := newAccountTestHandler(t, app)

	request := httptest.NewRequest(http.MethodGet, "/api/lazycat/oidc/config", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("config: expected 200, got %d: %s", response.Code, response.Body.String())
	}

	var config lazycatConfigResponse
	if err := json.Unmarshal(response.Body.Bytes(), &config); err != nil {
		t.Fatal(err)
	}
	if config.Enabled {
		t.Fatalf("expected Lazycat OIDC to be disabled, got %#v", config)
	}
	if !config.PasswordLoginEnabled {
		t.Fatal("password login should remain available outside Lazycat OIDC mode")
	}
}

func TestLazycatOIDCRoutesConfigureAndCompleteLogin(t *testing.T) {
	oauthServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/token":
			if err := request.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if request.Form.Get("code") != "auth-code" {
				t.Fatalf("unexpected code: %q", request.Form.Get("code"))
			}
			response.Header().Set("content-type", "application/json")
			_, _ = response.Write([]byte(`{"access_token":"lazycat-access","token_type":"Bearer"}`))
		case "/userinfo":
			if request.Header.Get("Authorization") != "Bearer lazycat-access" {
				t.Fatalf("unexpected authorization header: %q", request.Header.Get("Authorization"))
			}
			response.Header().Set("content-type", "application/json")
			_, _ = response.Write([]byte(`{"sub":"Owner.User","name":"Lazycat Owner","preferred_username":"owner"}`))
		default:
			http.NotFound(response, request)
		}
	}))
	defer oauthServer.Close()

	t.Setenv("LAZYCAT_AUTH_OIDC_CLIENT_ID", "client-id")
	t.Setenv("LAZYCAT_AUTH_OIDC_CLIENT_SECRET", "client-secret")
	t.Setenv("LAZYCAT_AUTH_OIDC_AUTH_URI", oauthServer.URL+"/auth")
	t.Setenv("LAZYCAT_AUTH_OIDC_TOKEN_URI", oauthServer.URL+"/token")
	t.Setenv("LAZYCAT_AUTH_OIDC_USERINFO_URI", oauthServer.URL+"/userinfo")

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	handler := newAccountTestHandler(t, app)

	configRequest := httptest.NewRequest(http.MethodGet, "/api/lazycat/oidc/config", nil)
	configRequest.Header.Set("X-Forwarded-Proto", "https")
	configRequest.Header.Set("X-Forwarded-Host", "workavera.example")
	configResponse := httptest.NewRecorder()
	handler.ServeHTTP(configResponse, configRequest)
	if configResponse.Code != http.StatusOK {
		t.Fatalf("config: expected 200, got %d: %s", configResponse.Code, configResponse.Body.String())
	}

	var config lazycatConfigResponse
	if err := json.Unmarshal(configResponse.Body.Bytes(), &config); err != nil {
		t.Fatal(err)
	}
	if !config.Enabled || config.LoginURL == "" {
		t.Fatalf("expected enabled config with login URL, got %#v", config)
	}
	if config.PasswordLoginEnabled {
		t.Fatal("Lazycat OIDC mode must not expose password login")
	}
	parsedLoginURL, err := url.Parse(config.LoginURL)
	if err != nil {
		t.Fatal(err)
	}
	state := parsedLoginURL.Query().Get("state")
	if state == "" {
		t.Fatalf("login URL missing state: %s", config.LoginURL)
	}

	cookies := configResponse.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != lazycatOIDCStateCookie {
		t.Fatalf("expected state cookie, got %#v", cookies)
	}

	callbackRequest := httptest.NewRequest(http.MethodGet, "/api/lazycat/oidc/callback?code=auth-code&state="+url.QueryEscape(state), nil)
	callbackRequest.Header.Set("X-Forwarded-Proto", "https")
	callbackRequest.Header.Set("X-Forwarded-Host", "workavera.example")
	callbackRequest.AddCookie(cookies[0])
	callbackResponse := httptest.NewRecorder()
	handler.ServeHTTP(callbackResponse, callbackRequest)
	if callbackResponse.Code != http.StatusOK {
		t.Fatalf("callback: expected 200, got %d: %s", callbackResponse.Code, callbackResponse.Body.String())
	}
	if !strings.Contains(callbackResponse.Body.String(), lazycatSessionStoreKey) {
		t.Fatalf("callback should hand off auth payload, got %s", callbackResponse.Body.String())
	}

	record, err := app.FindAuthRecordByEmail(usersCollection, "owner.user-"+shortHash("Owner.User")+"@lazycat.local")
	if err != nil {
		t.Fatal(err)
	}
	if record.GetString("name") != "Lazycat Owner" || !record.Verified() {
		t.Fatalf("unexpected local user: name=%q verified=%v", record.GetString("name"), record.Verified())
	}
}

func newAccountTestHandler(t *testing.T, app *tests.TestApp) http.Handler {
	t.Helper()
	Register(app)
	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.OnServe().Trigger(&core.ServeEvent{App: app, Router: router}, func(event *core.ServeEvent) error {
		return event.Next()
	}); err != nil {
		t.Fatal(err)
	}
	handler, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	return handler
}
