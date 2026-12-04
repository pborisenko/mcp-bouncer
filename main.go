package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
	"golang.org/x/time/rate"
	_ "modernc.org/sqlite"
)

const scope = "mcp"
const metadataPath = "/.well-known/oauth-protected-resource"
const loginTTL = 10 * time.Minute
const bodyLimit = 16 << 10

type config struct {
	issuer, listen, user, passwordHash, dbPath string
	codeTTL, accessTTL, refreshTTL             time.Duration
	redirects                                  map[string]bool
	resources                                  map[string]string // exact resource URI -> introspection secret
	logLevel                                   slog.Level
}

func env(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

func httpsURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	return u, err == nil && u.Scheme == "https" && u.Hostname() != "" &&
		u.User == nil && !strings.ContainsAny(raw, "#\\\t\r\n ")
}

func readConfig() (config, error) {
	c := config{
		issuer: os.Getenv("OAUTH_ISSUER"), listen: env("OAUTH_LISTEN", "127.0.0.1:9000"),
		user: os.Getenv("OAUTH_USER"), passwordHash: os.Getenv("OAUTH_PASSWORD_HASH"),
		dbPath: env("OAUTH_DB", "oauth.sqlite"), redirects: make(map[string]bool),
	}
	if u, ok := httpsURL(c.issuer); !ok || c.issuer != "https://"+u.Host {
		return c, errors.New("OAUTH_ISSUER must be an HTTPS origin without a trailing slash")
	}
	host, port, err := net.SplitHostPort(c.listen)
	if ip := net.ParseIP(host); err != nil || port == "" || ip == nil || !ip.IsLoopback() {
		return c, errors.New("OAUTH_LISTEN must use a loopback IP and port")
	}
	if c.user == "" || len(c.user) > 256 {
		return c, errors.New("invalid OAUTH_USER")
	}
	cost, err := bcrypt.Cost([]byte(c.passwordHash))
	if err != nil || len(c.passwordHash) != 60 || cost < 12 || cost > 15 {
		return c, errors.New("OAUTH_PASSWORD_HASH must be a bcrypt hash with cost 12–15")
	}
	if c.dbPath == "" || c.dbPath == ":memory:" || strings.HasPrefix(c.dbPath, "file:") {
		return c, errors.New("OAUTH_DB must be a persistent filesystem path")
	}
	for _, entry := range []struct {
		key, fallback string
		target        *time.Duration
	}{
		{"OAUTH_CODE_TTL", "5m", &c.codeTTL},
		{"OAUTH_ACCESS_TTL", "1h", &c.accessTTL},
		{"OAUTH_REFRESH_TTL", "720h", &c.refreshTTL},
	} {
		value, err := time.ParseDuration(env(entry.key, entry.fallback))
		if err != nil || value < time.Second || value%time.Second != 0 {
			return c, fmt.Errorf("invalid duration in %s", entry.key)
		}
		*entry.target = value
	}
	if err := c.logLevel.UnmarshalText([]byte(env("OAUTH_LOG_LEVEL", "INFO"))); err != nil {
		return c, errors.New("invalid OAUTH_LOG_LEVEL")
	}
	var redirects []string
	if json.Unmarshal([]byte(os.Getenv("OAUTH_REDIRECT_URIS")), &redirects) != nil || len(redirects) == 0 {
		return c, errors.New("OAUTH_REDIRECT_URIS must be a nonempty JSON array")
	}
	for _, raw := range redirects {
		u, ok := httpsURL(raw)
		if !ok || u.RawQuery != "" || u.ForceQuery {
			return c, errors.New("redirect URIs must be HTTPS without query or fragment")
		}
		c.redirects[raw] = true
	}
	if json.Unmarshal([]byte(os.Getenv("OAUTH_RESOURCES")), &c.resources) != nil || len(c.resources) == 0 {
		return c, errors.New("OAUTH_RESOURCES must be a nonempty JSON object")
	}
	paths, keys := make(map[string]bool), make(map[string]bool)
	for raw, secret := range c.resources {
		u, ok := httpsURL(raw)
		key, err := base64.RawURLEncoding.Strict().DecodeString(secret)
		if !ok || u.RawQuery != "" || u.ForceQuery || u.RawPath != "" || err != nil || len(key) != 32 || keys[secret] {
			return c, errors.New("invalid resource URI or introspection key in OAUTH_RESOURCES")
		}
		path := strings.ToLower(u.Host) + protectedPath(u)
		if paths[path] {
			return c, errors.New("duplicate protected resource metadata location")
		}
		paths[path], keys[secret] = true, true
	}
	return c, nil
}

func hash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomToken() string {
	var bytes [32]byte
	rand.Read(bytes[:])
	return base64.RawURLEncoding.EncodeToString(bytes[:])
}

type server struct {
	config
	db                                       *sql.DB
	loginLimit, registrationLimit, pageLimit *rate.Limiter
}

const schema = `
PRAGMA busy_timeout = 5000;
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS clients (
 id TEXT PRIMARY KEY, redirects TEXT NOT NULL, method TEXT NOT NULL, secret TEXT NOT NULL,
 refresh INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS logins (
 id TEXT PRIMARY KEY, csrf TEXT NOT NULL, request TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS codes (
 id TEXT PRIMARY KEY, request TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, client TEXT NOT NULL, resource TEXT NOT NULL,
 family TEXT NOT NULL, expires INTEGER NOT NULL, family_expires INTEGER NOT NULL,
 status TEXT NOT NULL DEFAULT 'active'
);
CREATE INDEX IF NOT EXISTS token_family ON tokens (family);
`

func openServer(c config) (*server, error) {
	db, err := sql.Open("sqlite", c.dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &server{c, db, rate.NewLimiter(rate.Every(5*time.Second), 5),
		rate.NewLimiter(rate.Every(time.Second), 10), rate.NewLimiter(5, 20)}, nil
}

func (s *server) cleanup(ctx context.Context) {
	now := time.Now().Unix()
	for _, query := range []string{
		"DELETE FROM logins WHERE expires <= ?", "DELETE FROM codes WHERE expires <= ?",
		"DELETE FROM tokens WHERE CASE WHEN kind = 'refresh' THEN family_expires ELSE expires END <= ?",
	} {
		if _, err := s.db.ExecContext(ctx, query, now); err != nil && ctx.Err() == nil {
			slog.Warn("database cleanup failed")
		}
	}
}

func protectedPath(u *url.URL) string {
	return metadataPath + strings.TrimSuffix(u.EscapedPath(), "/")
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.metadata)
	mux.HandleFunc("GET "+metadataPath, s.protectedMetadata)
	mux.HandleFunc("GET "+metadataPath+"/", s.protectedMetadata)
	mux.HandleFunc("GET /authorize", s.authorize)
	mux.HandleFunc("POST /authorize", s.login)
	mux.HandleFunc("POST /register", s.register)
	mux.HandleFunc("POST /token", s.token)
	mux.HandleFunc("POST /introspect", s.introspect)
	mux.HandleFunc("POST /revoke", s.revoke)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if err := s.db.PingContext(r.Context()); err != nil {
			apiError(w, 503, "temporarily_unavailable")
			return
		}
		writeJSON(w, 200, object{"status": "ok"})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
		mux.ServeHTTP(w, r)
	})
}

type object = map[string]any

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func apiError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, object{"error": code})
}

func internalError(w http.ResponseWriter) {
	slog.Error("database operation failed")
	apiError(w, 500, "server_error")
}

func (s *server) metadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, object{
		"issuer":                 s.issuer,
		"authorization_endpoint": s.issuer + "/authorize", "token_endpoint": s.issuer + "/token",
		"registration_endpoint": s.issuer + "/register", "introspection_endpoint": s.issuer + "/introspect",
		"revocation_endpoint":      s.issuer + "/revoke",
		"response_types_supported": []string{"code"}, "response_modes_supported": []string{"query"},
		"grant_types_supported": []string{"authorization_code", "refresh_token"},
		"scopes_supported":      []string{scope}, "code_challenge_methods_supported": []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none", "client_secret_basic", "client_secret_post"},
		"revocation_endpoint_auth_methods_supported":     []string{"none", "client_secret_basic", "client_secret_post"},
		"introspection_endpoint_auth_methods_supported":  []string{"client_secret_basic"},
		"authorization_response_iss_parameter_supported": true,
	})
}

func (s *server) protectedMetadata(w http.ResponseWriter, r *http.Request) {
	for resource := range s.resources {
		u, _ := url.Parse(resource)
		if strings.EqualFold(u.Host, r.Host) && protectedPath(u) == r.URL.EscapedPath() {
			writeJSON(w, 200, object{"resource": resource, "authorization_servers": []string{s.issuer},
				"scopes_supported": []string{scope}, "bearer_methods_supported": []string{"header"}})
			return
		}
	}
	http.NotFound(w, r)
}

func limit(w http.ResponseWriter, limiter *rate.Limiter) bool {
	if limiter.Allow() {
		return true
	}
	w.Header().Set("Retry-After", "5")
	apiError(w, 429, "temporarily_unavailable")
	return false
}

type registration struct {
	Redirects []string `json:"redirect_uris"`
	Method    string   `json:"token_endpoint_auth_method"`
	Grants    []string `json:"grant_types"`
	Responses []string `json:"response_types"`
	Scope     string   `json:"scope"`
}

func (s *server) register(w http.ResponseWriter, r *http.Request) {
	if !limit(w, s.registrationLimit) {
		return
	}
	var reg registration
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	decoder := json.NewDecoder(r.Body)
	if media != "application/json" || decoder.Decode(&reg) != nil || decoder.Decode(new(any)) != io.EOF {
		apiError(w, 400, "invalid_client_metadata")
		return
	}
	if len(reg.Redirects) == 0 || len(reg.Redirects) > 16 {
		apiError(w, 400, "invalid_redirect_uri")
		return
	}
	for _, redirect := range reg.Redirects {
		if !s.redirects[redirect] {
			apiError(w, 400, "invalid_redirect_uri")
			return
		}
	}
	if reg.Method == "" {
		reg.Method = "client_secret_basic"
	}
	if len(reg.Responses) == 0 {
		reg.Responses = []string{"code"}
	}
	if len(reg.Grants) == 0 {
		reg.Grants = []string{"authorization_code"}
	}
	grants := make(map[string]bool)
	for _, grant := range reg.Grants {
		if grants[grant] || (grant != "authorization_code" && grant != "refresh_token") {
			apiError(w, 400, "invalid_client_metadata")
			return
		}
		grants[grant] = true
	}
	if !grants["authorization_code"] || len(reg.Responses) != 1 || reg.Responses[0] != "code" ||
		(reg.Scope != "" && reg.Scope != scope) ||
		(reg.Method != "none" && reg.Method != "client_secret_basic" && reg.Method != "client_secret_post") {
		apiError(w, 400, "invalid_client_metadata")
		return
	}
	clientID, secret, secretHash := randomToken(), "", ""
	if reg.Method != "none" {
		secret = randomToken()
		secretHash = hash(secret)
	}
	redirects, _ := json.Marshal(reg.Redirects)
	_, err := s.db.ExecContext(r.Context(), "INSERT INTO clients VALUES(?,?,?,?,?)",
		clientID, string(redirects), reg.Method, secretHash, grants["refresh_token"])
	if err != nil {
		internalError(w)
		return
	}
	response := object{"client_id": clientID, "client_id_issued_at": time.Now().Unix(),
		"redirect_uris": reg.Redirects, "token_endpoint_auth_method": reg.Method,
		"grant_types": reg.Grants, "response_types": reg.Responses, "scope": scope}
	if secret != "" {
		response["client_secret"] = secret
		response["client_secret_expires_at"] = 0
	}
	writeJSON(w, 201, response)
}

func unique(values url.Values) bool {
	for _, entries := range values {
		if len(entries) != 1 {
			return false
		}
	}
	return true
}

func parseForm(w http.ResponseWriter, r *http.Request) bool {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.URL.RawQuery != "" || media != "application/x-www-form-urlencoded" ||
		r.ParseForm() != nil || !unique(r.PostForm) {
		apiError(w, 400, "invalid_request")
		return false
	}
	return true
}

type authorization struct {
	Client, Redirect, Resource, Challenge, State string
	HasState                                     bool
}

var pkceText = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func (s *server) callback(w http.ResponseWriter, r *http.Request, request authorization, key, value string) {
	u, _ := url.Parse(request.Redirect)
	q := url.Values{key: {value}, "iss": {s.issuer}}
	if request.HasState {
		q.Set("state", request.State)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

func (s *server) authorize(w http.ResponseWriter, r *http.Request) {
	if !limit(w, s.pageLimit) {
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	request := authorization{q.Get("client_id"), q.Get("redirect_uri"), q.Get("resource"),
		q.Get("code_challenge"), q.Get("state"), q.Has("state")}
	if err != nil || !unique(q) || !s.redirects[request.Redirect] || len(request.State) > 2048 {
		apiError(w, 400, "invalid_request")
		return
	}
	var registered string
	err = s.db.QueryRowContext(r.Context(), "SELECT redirects FROM clients WHERE id=?", request.Client).Scan(&registered)
	if errors.Is(err, sql.ErrNoRows) {
		apiError(w, 400, "invalid_client")
		return
	}
	var redirects []string
	if err != nil || json.Unmarshal([]byte(registered), &redirects) != nil {
		internalError(w)
		return
	}
	allowed := false
	for _, redirect := range redirects {
		allowed = allowed || redirect == request.Redirect
	}
	if !allowed {
		apiError(w, 400, "invalid_request")
		return
	}
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(request.Challenge)
	switch {
	case q.Get("response_type") != "code":
		s.callback(w, r, request, "error", "unsupported_response_type")
	case q.Get("code_challenge_method") != "S256" || err != nil || len(challenge) != sha256.Size:
		s.callback(w, r, request, "error", "invalid_request")
	case s.resources[request.Resource] == "":
		s.callback(w, r, request, "error", "invalid_target")
	case q.Get("scope") != "" && q.Get("scope") != scope:
		s.callback(w, r, request, "error", "invalid_scope")
	default:
		s.loginPage(w, r, request, false)
	}
}

var loginHTML = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Доступ к MCP</title><style>
body{font:1rem system-ui,sans-serif;background:#f2f5f4;color:#142e28;min-height:100vh;margin:0;
display:grid;place-items:center}main{box-sizing:border-box;width:min(30rem,calc(100% - 2rem));
background:white;padding:2rem;border:1px solid #d5e0dc;border-radius:1rem}h1{margin-top:0}
form,label{display:grid;gap:.5rem}form{gap:1rem}input,button{box-sizing:border-box;width:100%;
font:inherit;padding:.65rem;border:1px solid #637771;border-radius:.45rem}button{background:#145544;color:white}
p{overflow-wrap:anywhere}button.secondary{color:#145544;background:white}
</style></head><body><main><h1>Доступ к MCP</h1>
<p>Приложение запрашивает доступ к <strong>{{.Resource}}</strong>.</p>
{{if .Failed}}<p role="alert">Неверный логин или пароль.</p>{{end}}
<form method="post" action="/authorize">
<input type="hidden" name="flow" value="{{.Flow}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Логин<input name="username" autocomplete="username" required maxlength="256"></label>
<label>Пароль<input name="password" type="password" autocomplete="current-password" required></label>
<button name="decision" value="allow">Войти и разрешить</button>
<button class="secondary" name="decision" value="deny" formnovalidate>Отказать</button>
</form></main></body></html>`))

func (s *server) loginPage(w http.ResponseWriter, r *http.Request, request authorization, failed bool) {
	flow, csrf, cookie := randomToken(), randomToken(), randomToken()
	payload, _ := json.Marshal(request)
	_, err := s.db.ExecContext(r.Context(), "INSERT INTO logins VALUES(?,?,?,?)",
		hash(flow+cookie), hash(csrf), string(payload), time.Now().Add(loginTTL).Unix())
	if err != nil {
		internalError(w)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "__Host-oauth_login", Value: cookie, Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(loginTTL.Seconds())})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	if failed {
		w.WriteHeader(401)
	}
	_ = loginHTML.Execute(w, object{"Flow": flow, "CSRF": csrf, "Resource": request.Resource, "Failed": failed})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if !parseForm(w, r) {
		return
	}
	cookie, err := r.Cookie("__Host-oauth_login")
	form := r.PostForm
	if origin := r.Header.Get("Origin"); err != nil || (origin != "" && origin != s.issuer) ||
		(form.Get("decision") != "allow" && form.Get("decision") != "deny") {
		apiError(w, 400, "invalid_request")
		return
	}
	if form.Get("decision") == "allow" && !limit(w, s.loginLimit) {
		return
	}
	var payload string
	err = s.db.QueryRowContext(r.Context(), `
DELETE FROM logins WHERE id=? AND csrf=? AND expires>? RETURNING request`,
		hash(form.Get("flow")+cookie.Value), hash(form.Get("csrf")), time.Now().Unix()).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		apiError(w, 400, "invalid_request")
		return
	}
	var request authorization
	if err != nil || json.Unmarshal([]byte(payload), &request) != nil {
		internalError(w)
		return
	}
	if !s.redirects[request.Redirect] {
		apiError(w, 400, "invalid_request")
		return
	}
	if form.Get("decision") == "deny" {
		s.callback(w, r, request, "error", "access_denied")
		return
	}
	password := form.Get("password")
	if len(password) > 72 {
		password = ""
	}
	passwordOK := bcrypt.CompareHashAndPassword([]byte(s.passwordHash), []byte(password)) == nil
	if !passwordOK || subtle.ConstantTimeCompare([]byte(hash(form.Get("username"))), []byte(hash(s.user))) != 1 {
		s.loginPage(w, r, request, true)
		return
	}
	if s.resources[request.Resource] == "" {
		s.callback(w, r, request, "error", "invalid_target")
		return
	}
	code := randomToken()
	if _, err := s.db.ExecContext(r.Context(), "INSERT INTO codes VALUES(?,?,?)",
		hash(code), payload, time.Now().Add(s.codeTTL).Unix()); err != nil {
		internalError(w)
		return
	}
	s.callback(w, r, request, "code", code)
}

func (s *server) authenticateClient(r *http.Request) (id string, refresh, authenticated bool, err error) {
	form := r.PostForm
	id, secret := form.Get("client_id"), form.Get("client_secret")
	method := "none"
	if r.Header.Get("Authorization") != "" {
		if form.Has("client_id") || form.Has("client_secret") {
			return "", false, false, nil
		}
		rawID, rawSecret, ok := r.BasicAuth()
		if !ok {
			return "", false, false, nil
		}
		id, err = url.QueryUnescape(rawID)
		if err != nil {
			return "", false, false, nil
		}
		secret, err = url.QueryUnescape(rawSecret)
		if err != nil {
			return "", false, false, nil
		}
		method = "client_secret_basic"
	} else if form.Has("client_secret") {
		method = "client_secret_post"
	}
	var registeredMethod, secretHash string
	err = s.db.QueryRowContext(r.Context(), "SELECT method,secret,refresh FROM clients WHERE id=?", id).
		Scan(&registeredMethod, &secretHash, &refresh)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, false, nil
	}
	authenticated = registeredMethod == method && (method == "none" ||
		subtle.ConstantTimeCompare([]byte(hash(secret)), []byte(secretHash)) == 1)
	return id, refresh, authenticated, err
}

func (s *server) requireClient(w http.ResponseWriter, r *http.Request) (string, bool, bool) {
	id, refresh, ok, err := s.authenticateClient(r)
	if err != nil {
		internalError(w)
		return "", false, false
	}
	if !ok {
		status := 400
		if r.Header.Get("Authorization") != "" {
			status = 401
			w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
		}
		apiError(w, status, "invalid_client")
	}
	return id, refresh, ok
}

func (s *server) token(w http.ResponseWriter, r *http.Request) {
	if !parseForm(w, r) {
		return
	}
	client, canRefresh, ok := s.requireClient(w, r)
	if !ok {
		return
	}
	form := r.PostForm
	resource := form.Get("resource")
	grant := form.Get("grant_type")
	switch grant {
	case "authorization_code":
		if form.Get("code") == "" || !pkceText.MatchString(form.Get("code_verifier")) {
			apiError(w, 400, "invalid_request")
			return
		}
	case "refresh_token":
		if !canRefresh {
			apiError(w, 400, "unauthorized_client")
			return
		}
		if form.Get("refresh_token") == "" {
			apiError(w, 400, "invalid_request")
			return
		}
		if form.Has("scope") && form.Get("scope") != scope {
			apiError(w, 400, "invalid_scope")
			return
		}
	default:
		apiError(w, 400, "unsupported_grant_type")
		return
	}
	if (grant == "authorization_code" || form.Has("resource")) && s.resources[resource] == "" {
		apiError(w, 400, "invalid_target")
		return
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		internalError(w)
		return
	}
	defer tx.Rollback()
	now := time.Now()
	family, familyExpires := randomToken(), now.Add(s.refreshTTL).Unix()
	if grant == "authorization_code" {
		var payload string
		var expires int64
		id := hash(form.Get("code"))
		err = tx.QueryRowContext(ctx, "SELECT request,expires FROM codes WHERE id=?", id).Scan(&payload, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			apiError(w, 400, "invalid_grant")
			return
		}
		var request authorization
		if err != nil || json.Unmarshal([]byte(payload), &request) != nil {
			internalError(w)
			return
		}
		if expires <= now.Unix() || request.Client != client ||
			(form.Has("redirect_uri") && request.Redirect != form.Get("redirect_uri")) ||
			!s.redirects[request.Redirect] ||
			subtle.ConstantTimeCompare([]byte(hash(form.Get("code_verifier"))), []byte(request.Challenge)) != 1 {
			apiError(w, 400, "invalid_grant")
			return
		}
		if resource != request.Resource {
			apiError(w, 400, "invalid_target")
			return
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM codes WHERE id=?", id)
	} else {
		id := hash(form.Get("refresh_token"))
		var boundResource, status string
		err = tx.QueryRowContext(ctx, `
SELECT resource,family,family_expires,status FROM tokens WHERE id=? AND kind='refresh' AND client=?`,
			id, client).Scan(&boundResource, &family, &familyExpires, &status)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			apiError(w, 400, "invalid_grant")
			return
		case err != nil:
			internalError(w)
			return
		case familyExpires <= now.Unix() || status == "revoked":
			apiError(w, 400, "invalid_grant")
			return
		case (resource != "" && resource != boundResource) || s.resources[boundResource] == "":
			apiError(w, 400, "invalid_target")
			return
		case status == "used":
			if _, err := tx.ExecContext(ctx, "UPDATE tokens SET status='revoked' WHERE family=?", family); err != nil || tx.Commit() != nil {
				internalError(w)
				return
			}
			slog.Warn("refresh token reuse detected")
			apiError(w, 400, "invalid_grant")
			return
		}
		resource = boundResource
		_, err = tx.ExecContext(ctx, "UPDATE tokens SET status='used' WHERE id=?", id)
	}
	if err != nil {
		internalError(w)
		return
	}
	access, refresh := randomToken(), ""
	_, err = tx.ExecContext(ctx, `INSERT INTO tokens(id,kind,client,resource,family,expires,family_expires)
VALUES (?,'access',?,?,?,?,?)`, hash(access), client, resource, family, now.Add(s.accessTTL).Unix(), familyExpires)
	if err == nil && canRefresh {
		refresh = randomToken()
		_, err = tx.ExecContext(ctx, `INSERT INTO tokens(id,kind,client,resource,family,expires,family_expires)
VALUES (?,'refresh',?,?,?,?,?)`, hash(refresh), client, resource, family, familyExpires, familyExpires)
	}
	if err != nil || tx.Commit() != nil {
		internalError(w)
		return
	}
	w.Header().Set("Pragma", "no-cache")
	response := object{"access_token": access, "token_type": "Bearer", "expires_in": int64(s.accessTTL / time.Second), "scope": scope}
	if refresh != "" {
		response["refresh_token"] = refresh
	}
	writeJSON(w, 200, response)
}

func (s *server) introspect(w http.ResponseWriter, r *http.Request) {
	encodedResource, secret, ok := r.BasicAuth()
	resource, decodeErr := url.QueryUnescape(encodedResource)
	expected := s.resources[resource]
	if !ok || decodeErr != nil || expected == "" || subtle.ConstantTimeCompare([]byte(hash(secret)), []byte(hash(expected))) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="introspection"`)
		apiError(w, 401, "invalid_client")
		return
	}
	if !parseForm(w, r) {
		return
	}
	token := r.PostForm.Get("token")
	if token == "" {
		apiError(w, 400, "invalid_request")
		return
	}
	var client string
	var expires int64
	err := s.db.QueryRowContext(r.Context(), `
SELECT client,expires FROM tokens WHERE id=? AND kind='access' AND resource=? AND status='active' AND expires>?`,
		hash(token), resource, time.Now().Unix()).Scan(&client, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, 200, object{"active": false})
		return
	}
	if err != nil {
		internalError(w)
		return
	}
	writeJSON(w, 200, object{"active": true, "client_id": client, "token_type": "Bearer",
		"scope": scope, "aud": resource, "iss": s.issuer, "sub": s.user, "exp": expires})
}

func (s *server) revoke(w http.ResponseWriter, r *http.Request) {
	if !parseForm(w, r) {
		return
	}
	client, _, ok := s.requireClient(w, r)
	if !ok {
		return
	}
	token := r.PostForm.Get("token")
	if token == "" {
		apiError(w, 400, "invalid_request")
		return
	}
	id := hash(token)
	_, err := s.db.ExecContext(r.Context(), `
UPDATE tokens SET status='revoked' WHERE client=? AND
(id=? OR family=(SELECT family FROM tokens WHERE id=? AND client=? AND kind='refresh'))`,
		client, id, id, client)
	if err != nil {
		internalError(w)
		return
	}
	w.WriteHeader(200)
}

func passwordHash() error {
	fmt.Fprint(os.Stderr, "Пароль (от 1 до 72 байт): ")
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil || len(password) == 0 || len(password) > 72 {
		return errors.New("cannot read password (requires a terminal and 1–72 bytes)")
	}
	defer clear(password)
	fmt.Fprint(os.Stderr, "Повторите пароль: ")
	confirmation, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	defer clear(confirmation)
	if err != nil || subtle.ConstantTimeCompare(password, confirmation) != 1 {
		return errors.New("password confirmation failed")
	}
	value, err := bcrypt.GenerateFromPassword(password, 12)
	if err == nil {
		fmt.Println(string(value))
	}
	return err
}

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "hash-password" {
		return passwordHash()
	}
	if len(os.Args) == 2 && os.Args[1] == "introspection-key" {
		var bytes [32]byte
		rand.Read(bytes[:])
		fmt.Println(base64.RawURLEncoding.EncodeToString(bytes[:]))
		return nil
	}
	if len(os.Args) != 1 {
		return errors.New("usage: mcp-oauth [hash-password|introspection-key]")
	}
	c, err := readConfig()
	if err != nil {
		return err
	}
	slog.SetLogLoggerLevel(c.logLevel)
	syscall.Umask(0077)
	s, err := openServer(c)
	if err != nil {
		return errors.New("cannot initialize SQLite database")
	}
	defer s.db.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			s.cleanup(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	httpServer := &http.Server{Addr: c.listen, Handler: s.routes(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10}
	listener, err := net.Listen("tcp", c.listen)
	if err != nil {
		return errors.New("cannot listen on OAUTH_LISTEN")
	}
	done := make(chan error, 1)
	go func() { done <- httpServer.Serve(listener) }()
	slog.Info("OAuth server listening", "address", c.listen)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdown)
	}
}

func main() {
	if err := run(); err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}
