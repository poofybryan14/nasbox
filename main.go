package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"
)

//go:embed app.html
var page []byte

var (
	db      *sql.DB
	tmpDir  string
	hashMu  sync.Mutex // un seul Argon2 à la fois : RAM bornée
	rateMu  sync.Mutex
	hits    = map[string]int{}
	window  int64
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func rnd(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func argon(pw, salt string) string {
	hashMu.Lock()
	defer hashMu.Unlock()
	return base64.RawStdEncoding.EncodeToString(argon2.IDKey([]byte(pw), []byte(salt), 2, 19*1024, 1, 32))
}
func hashPw(pw string) string { s := rnd(16); return s + "$" + argon(pw, s) }
func checkPw(pw, h string) bool {
	s, k, ok := strings.Cut(h, "$")
	return ok && subtle.ConstantTimeCompare([]byte(argon(pw, s)), []byte(k)) == 1
}

// limited compte les essais par IP et par minute.
func limited(r *http.Request, bucket string, max int) bool {
	ip, _ := clientIP(r)
	rateMu.Lock()
	defer rateMu.Unlock()
	if m := time.Now().Unix() / 60; m != window {
		window, hits = m, map[string]int{}
	}
	hits[bucket+ip]++
	return hits[bucket+ip] > max
}
func env2(v, d string) string {
	if v != "" {
		return v
	}
	return d
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
func body(w http.ResponseWriter, r *http.Request, v any) bool {
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(v) != nil {
		http.Error(w, "requête invalide", 400)
		return false
	}
	return true
}

// who renvoie "web" (session), "api" (jeton permanent) ou "".
func who(r *http.Request) string {
	tok := sessionToken(r)
	if tok == "" {
		return ""
	}
	bearer := strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")
	var kind string
	var exp int64
	h, now := sha(tok), time.Now().Unix()
	if db.QueryRow("SELECT kind,expires FROM tokens WHERE hash=?", h).Scan(&kind, &exp) != nil {
		if bearer {
			logAuth(r, "auth_failure", "token")
		}
		return ""
	}
	if (exp > 0 && exp <= now) || (!bearer && kind != "web") {
		return ""
	}
	ip, _ := clientIP(r)
	agent := r.UserAgent()
	db.Exec("UPDATE tokens SET seen=?,ip=?,agent=? WHERE hash=? AND seen<?", now, ip, agent[:min(200, len(agent))], h, now-300)
	return kind
}
func guard(webOnly bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if k := who(r); k == "" || (webOnly && k != "web") {
			http.Error(w, "non autorisé", 401)
			return
		}
		h(w, r)
	}
}

func setCookie(w http.ResponseWriter, r *http.Request, v string, age int) {
	// Secure uniquement en HTTPS (via le tunnel) : le HTTP local reste utilisable.
	secure := os.Getenv("COOKIE_SECURE") == "true" && r.Header.Get("X-Forwarded-Proto") == "https"
	http.SetCookie(w, &http.Cookie{Name: "session", Value: v, Path: "/", MaxAge: age, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
}

func login(w http.ResponseWriter, r *http.Request) {
	if limited(r, "login", 10) {
		logAuth(r, "auth_failure", "ratelimit")
		http.Error(w, "trop d’essais, attends une minute", 429)
		return
	}
	var in struct{ User, Password, Code, Client string }
	if !body(w, r, &in) {
		return
	}
	var u, h string
	db.QueryRow("SELECT user,hash FROM admin").Scan(&u, &h)
	if ok := checkPw(in.Password, h); !ok || in.User != u {
		logAuth(r, "auth_failure", "password")
		http.Error(w, "identifiants incorrects", 401)
		return
	}
	if !secondFactor(w, r, in.Code) {
		return
	}
	t, age, now := rnd(32), sessionHours()*3600, time.Now().Unix()
	ip, _ := clientIP(r)
	agent := r.UserAgent()
	if _, err := db.Exec("INSERT INTO tokens(hash,name,kind,expires,agent,ip,created,seen) VALUES(?,'session','web',?,?,?,?,?)", sha(t), now+int64(age), agent[:min(200, len(agent))], ip, now, now); err != nil {
		fail(w, err)
		return
	}
	logAuth(r, "auth_success", "login")
	if in.Client != "" { // application mobile : le jeton de session, sans cookie
		reply(w, map[string]any{"token": t, "expires": now + int64(age)})
		return
	}
	setCookie(w, r, t, age)
}

func initDB(file string) {
	var err error
	db, err = sql.Open("sqlite", "file:"+file+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		log.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`
CREATE TABLE IF NOT EXISTS admin(id INTEGER PRIMARY KEY CHECK(id=1), user TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS tokens(id INTEGER PRIMARY KEY, hash TEXT UNIQUE, name TEXT, kind TEXT, expires INTEGER);
CREATE TABLE IF NOT EXISTS shares(id INTEGER PRIMARY KEY, token TEXT UNIQUE, path TEXT, perms TEXT, expires INTEGER, pw TEXT, max INTEGER);
CREATE TABLE IF NOT EXISTS photo_folders(id INTEGER PRIMARY KEY, path TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, title TEXT, body TEXT, pinned INTEGER, color TEXT, tags TEXT, updated INTEGER);`)
	if err != nil {
		log.Fatal(err)
	}
	db.Exec("ALTER TABLE shares ADD COLUMN mount TEXT NOT NULL DEFAULT ''") // migration
	var n int
	db.QueryRow("SELECT COUNT(*) FROM admin").Scan(&n)
	if n == 0 {
		pw := os.Getenv("ADMIN_PASSWORD")
		if len(pw) < 12 {
			log.Fatal("premier démarrage : ADMIN_PASSWORD (12 caractères min.) requis")
		}
		if _, err = db.Exec("INSERT INTO admin VALUES(1,?,?)", env("ADMIN_USER", "admin"), hashPw(pw)); err != nil {
			log.Fatal(err)
		}
	}
	db.Exec("DELETE FROM tokens WHERE expires>0 AND expires<?", time.Now().AddDate(0, 0, -30).Unix())
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func main() {
	var err error
	openMounts()
	tmpDir = path.Join(env("CACHE_DIR", "/cache"), "tmp")
	os.RemoveAll(tmpDir)
	if err = os.MkdirAll(tmpDir, 0o700); err != nil {
		log.Fatal(err)
	}
	initDB(path.Join(env("CONFIG_DIR", "/config"), "app.db"))
	securityInit()
	for _, suffix := range []string{"", "-wal", "-shm"} { // secret TOTP et liens de partage
		os.Chmod(path.Join(env("CONFIG_DIR", "/config"), "app.db")+suffix, 0o600)
	}

	m := http.NewServeMux()
	script := page[bytes.Index(page, []byte("<script>"))+len("<script>") : bytes.LastIndex(page, []byte("</script>"))]
	sum := sha256.Sum256(script)
	csp := "default-src 'none'; script-src 'self' 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; style-src 'unsafe-inline'; img-src 'self'; media-src 'self'; connect-src 'self'; frame-src 'self'; frame-ancestors 'self'; form-action 'self'; base-uri 'none'"
	html := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Write(page)
	}
	m.HandleFunc("GET /{$}", html)
	m.HandleFunc("GET /api/v1/ping", func(w http.ResponseWriter, _ *http.Request) { reply(w, map[string]string{"app": "nasbox"}) })
	m.HandleFunc("POST /api/v1/login", login)
	m.HandleFunc("POST /api/v1/logout", guard(true, func(w http.ResponseWriter, r *http.Request) {
		db.Exec("DELETE FROM tokens WHERE hash=?", sha(sessionToken(r)))
		setCookie(w, r, "", -1)
	}))

	// Jetons API : gérables uniquement depuis une session web.
	m.HandleFunc("GET /api/v1/tokens", guard(true, listTokens))
	m.HandleFunc("POST /api/v1/tokens", guard(true, func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Name string }
		if !body(w, r, &in) {
			return
		}
		t := rnd(32)
		if _, err := db.Exec("INSERT INTO tokens(hash,name,kind,expires) VALUES(?,?,'api',0)", sha(t), in.Name); err != nil {
			fail(w, err)
			return
		}
		reply(w, map[string]string{"token": t})
	}))
	m.HandleFunc("DELETE /api/v1/tokens/{id}", guard(true, func(_ http.ResponseWriter, r *http.Request) {
		db.Exec("DELETE FROM tokens WHERE id=? AND kind='api'", r.PathValue("id"))
	}))

	m.HandleFunc("GET /api/v1/shares", guard(false, listShares))
	m.HandleFunc("POST /api/v1/shares", guard(false, createShare))
	m.HandleFunc("DELETE /api/v1/shares/{id}", guard(false, func(_ http.ResponseWriter, r *http.Request) {
		db.Exec("DELETE FROM shares WHERE id=?", r.PathValue("id"))
	}))

	fileRoutes(m, "/api/v1", adminAccess)
	securityRoutes(m)
	fileRoutes(m, "/s/{token}", shareAccess)
	m.HandleFunc("GET /s/{token}", func(w http.ResponseWriter, r *http.Request) {
		if a := shareAccess(w, r); a != nil {
			a.close()
			html(w, r)
		}
	})

	srv := &http.Server{
		Addr:              ":" + env("PORT", "8080"),
		Handler:           http.NewCrossOriginProtection().Handler(headers(audit(confirmGuard(m)))), // anti-CSRF + confirmations
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	log.Fatal(srv.ListenAndServe())
}
