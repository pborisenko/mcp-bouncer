package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const testRedirect = "https://chatgpt.com/connector_platform_oauth_redirect"
const testResource = "https://mcp.example.org/mcp"
const otherResource = "https://mcp.example.org/other"
const verifier = "abcdefghijklmnopqrstuvwxyz0123456789-._~ABCDE"

type fixture struct {
	t *testing.T
	*server
}

func setup(t *testing.T) fixture {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte("correct password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	s, err := openServer(config{
		issuer: "https://auth.example.org", user: "owner", passwordHash: string(h),
		dbPath:  filepath.Join(t.TempDir(), "oauth.sqlite"),
		codeTTL: 5 * time.Minute, accessTTL: time.Hour, refreshTTL: 30 * 24 * time.Hour,
		redirects: map[string]bool{testRedirect: true},
		resources: map[string]string{testResource: "resource-key", otherResource: "other-key"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.db.Close() })
	return fixture{t, s}
}

func (f fixture) send(r *http.Request, status int) *httptest.ResponseRecorder {
	f.t.Helper()
	w := httptest.NewRecorder()
	f.routes().ServeHTTP(w, r)
	if w.Code != status {
		f.t.Fatalf("%s %s: got HTTP %d, want %d", r.Method, r.URL.Path, w.Code, status)
	}
	return w
}

func formRequest(path string, fields url.Values) *http.Request {
	r := httptest.NewRequest("POST", path, strings.NewReader(fields.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func decode(t *testing.T, w *httptest.ResponseRecorder) object {
	t.Helper()
	var result object
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func (f fixture) register(method, redirect string, status int) object {
	f.t.Helper()
	body, err := json.Marshal(object{"redirect_uris": []string{redirect},
		"token_endpoint_auth_method": method, "grant_types": []string{"authorization_code", "refresh_token"}})
	if err != nil {
		f.t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/register", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	return decode(f.t, f.send(r, status))
}

func authFields(client string) url.Values {
	return url.Values{"client_id": {client}, "redirect_uri": {testRedirect},
		"resource": {testResource}, "response_type": {"code"}, "code_challenge": {hash(verifier)},
		"code_challenge_method": {"S256"}, "scope": {"mcp"}, "state": {"random callback state"}}
}

var inputRE = regexp.MustCompile(`name="(flow|csrf)" value="([^"]+)"`)

func (f fixture) loginForm(client string) (url.Values, *http.Cookie) {
	f.t.Helper()
	w := f.send(httptest.NewRequest("GET", "/authorize?"+authFields(client).Encode(), nil), 200)
	form := url.Values{"username": {"owner"}, "password": {"correct password"}, "decision": {"allow"}}
	for _, match := range inputRE.FindAllStringSubmatch(w.Body.String(), -1) {
		form.Set(match[1], match[2])
	}
	cookies := w.Result().Cookies()
	if !form.Has("csrf") || !form.Has("flow") || len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		f.t.Fatal("login form missing CSRF protection")
	}
	return form, cookies[0]
}

func (f fixture) submitLogin(form url.Values, cookie *http.Cookie, status int) *httptest.ResponseRecorder {
	f.t.Helper()
	r := formRequest("/authorize", form)
	r.AddCookie(cookie)
	return f.send(r, status)
}

func (f fixture) code(client string) string {
	f.t.Helper()
	form, cookie := f.loginForm(client)
	w := f.submitLogin(form, cookie, 303)
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		f.t.Fatal(err)
	}
	q := u.Query()
	if q.Get("iss") != f.issuer || q.Get("state") != "random callback state" || q.Get("code") == "" {
		f.t.Fatal("invalid authorization redirect")
	}
	return q.Get("code")
}

func exchange(client, code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {client},
		"code": {code}, "code_verifier": {verifier}, "resource": {testResource}, "redirect_uri": {testRedirect}}
}

func (f fixture) token(form url.Values, status int) object {
	f.t.Helper()
	return decode(f.t, f.send(formRequest("/token", form), status))
}

func (f fixture) introspect(token, resource, secret string, status int) object {
	f.t.Helper()
	r := formRequest("/introspect", url.Values{"token": {token}})
	r.SetBasicAuth(url.QueryEscape(resource), secret)
	return decode(f.t, f.send(r, status))
}

func TestLifecycleAndResourceIsolation(t *testing.T) {
	f := setup(t)
	meta := decode(t, f.send(httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil), 200))
	if meta["authorization_response_iss_parameter_supported"] != true || meta["issuer"] != f.issuer {
		t.Fatal("invalid authorization server metadata")
	}
	meta = decode(t, f.send(httptest.NewRequest("GET", "https://mcp.example.org"+metadataPath+"/mcp", nil), 200))
	if meta["resource"] != testResource {
		t.Fatal("invalid protected resource metadata")
	}
	f.send(httptest.NewRequest("GET", "https://unknown.example.org"+metadataPath+"/mcp", nil), 404)
	client := f.register("none", testRedirect, 201)["client_id"].(string)
	form := exchange(client, f.code(client))
	form.Set("resource", otherResource)
	if f.token(form, 400)["error"] != "invalid_target" {
		t.Fatal("wrong resource accepted")
	}
	form.Set("resource", testResource)
	form.Set("code_verifier", strings.Repeat("x", 43))
	if f.token(form, 400)["error"] != "invalid_grant" {
		t.Fatal("wrong PKCE verifier accepted")
	}
	form.Set("code_verifier", verifier)
	form.Set("redirect_uri", testRedirect+"/wrong")
	f.token(form, 400)
	form.Del("redirect_uri") // OAuth 2.1 omits redirect_uri at the token endpoint.
	tokens := f.token(form, 200)
	f.token(form, 400)
	access, refresh := tokens["access_token"].(string), tokens["refresh_token"].(string)
	f.introspect(access, testResource, "wrong key", 401)
	if f.introspect(access, otherResource, "other-key", 200)["active"] != false ||
		f.introspect(refresh, testResource, "resource-key", 200)["active"] != false {
		t.Fatal("introspection exposed a token to the wrong resource or of the wrong kind")
	}

	if err := f.db.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := openServer(f.config)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.db.Close()
	f.server = restarted
	claims := f.introspect(access, testResource, "resource-key", 200)
	if claims["active"] != true || claims["aud"] != testResource || claims["scope"] != "mcp" || claims["iss"] != f.issuer {
		t.Fatal("invalid token claims after restart")
	}
	refreshForm := url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {refresh}}
	rotated := f.token(refreshForm, 200)
	if rotated["refresh_token"] == refresh {
		t.Fatal("refresh token did not rotate")
	}
	f.token(refreshForm, 400)
	for _, token := range []string{access, rotated["access_token"].(string)} {
		if f.introspect(token, testResource, "resource-key", 200)["active"] != false {
			t.Fatal("token survived refresh replay")
		}
	}
	refreshForm.Set("refresh_token", rotated["refresh_token"].(string))
	f.token(refreshForm, 400)
}

func TestAuthorizationRejections(t *testing.T) {
	f := setup(t)
	f.register("none", testRedirect+"/wrong", 400)
	client := f.register("none", testRedirect, 201)["client_id"].(string)
	fields := authFields(client)
	fields.Set("redirect_uri", testRedirect+"/wrong")
	w := f.send(httptest.NewRequest("GET", "/authorize?"+fields.Encode(), nil), 400)
	if w.Header().Get("Location") != "" {
		t.Fatal("redirected to unregistered callback")
	}
	fields = authFields(client)
	fields.Set("code_challenge_method", "plain")
	w = f.send(httptest.NewRequest("GET", "/authorize?"+fields.Encode(), nil), 303)
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil || u.Query().Get("iss") != f.issuer || u.Query().Get("error") != "invalid_request" {
		t.Fatal("invalid error callback")
	}

	form, cookie := f.loginForm(client)
	csrf := form.Get("csrf")
	form.Set("csrf", "wrong")
	f.submitLogin(form, cookie, 400)
	form.Set("csrf", csrf)
	form.Set("password", "wrong")
	f.submitLogin(form, cookie, 401)
	form.Set("password", "correct password")
	f.submitLogin(form, cookie, 400)
	form, cookie = f.loginForm(client)
	form.Set("decision", "deny")
	w = f.submitLogin(form, cookie, 303)
	if !strings.Contains(w.Header().Get("Location"), "error=access_denied") {
		t.Fatal("denial did not get an error callback")
	}
	f.loginLimit.SetBurst(0)
	form, cookie = f.loginForm(client)
	f.submitLogin(form, cookie, 429)
}

func TestConfidentialClientRevocationAndExpiry(t *testing.T) {
	f := setup(t)
	reg := f.register("client_secret_basic", testRedirect, 201)
	client, secret := reg["client_id"].(string), reg["client_secret"].(string)
	form := exchange(client, f.code(client))
	f.token(form, 400)
	form.Del("client_id")
	r := formRequest("/token", form)
	r.SetBasicAuth(client, "wrong")
	f.send(r, 401)
	r = formRequest("/token", form)
	r.SetBasicAuth(client, secret)
	tokens := decode(t, f.send(r, 200))
	access, refresh := tokens["access_token"].(string), tokens["refresh_token"].(string)
	var count int
	if err := f.db.QueryRow("SELECT count(*) FROM tokens WHERE id=? OR id=?", access, refresh).Scan(&count); err != nil || count != 0 {
		t.Fatal("token was stored in plaintext or could not inspect storage")
	}
	r = formRequest("/revoke", url.Values{"token": {refresh}})
	r.SetBasicAuth(client, secret)
	f.send(r, 200)
	if f.introspect(access, testResource, "resource-key", 200)["active"] != false {
		t.Fatal("revocation did not invalidate access token")
	}

	publicClient := f.register("none", testRedirect, 201)["client_id"].(string)
	expiredCode := f.code(publicClient)
	if _, err := f.db.Exec("UPDATE codes SET expires=0 WHERE id=?", hash(expiredCode)); err != nil {
		t.Fatal(err)
	}
	f.token(exchange(publicClient, expiredCode), 400)
	tokens = f.token(exchange(publicClient, f.code(publicClient)), 200)
	access = tokens["access_token"].(string)
	if _, err := f.db.Exec("UPDATE tokens SET expires=0 WHERE id=?", hash(access)); err != nil {
		t.Fatal(err)
	}
	if f.introspect(access, testResource, "resource-key", 200)["active"] != false {
		t.Fatal("expired access token accepted")
	}
}

func TestConcurrentCodeExchange(t *testing.T) {
	f := setup(t)
	client := f.register("none", testRedirect, 201)["client_id"].(string)
	form := exchange(client, f.code(client))
	handler := f.routes()
	start := make(chan struct{})
	statuses := make(chan int, 2)
	var group sync.WaitGroup
	for range 2 {
		group.Go(func() {
			<-start
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, formRequest("/token", form))
			statuses <- w.Code
		})
	}
	close(start)
	group.Wait()
	close(statuses)
	counts := make(map[int]int)
	for status := range statuses {
		counts[status]++
	}
	if counts[http.StatusOK] != 1 || counts[http.StatusBadRequest] != 1 {
		t.Fatalf("same authorization code redeemed concurrently: %v", counts)
	}
}
