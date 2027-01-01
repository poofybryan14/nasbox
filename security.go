package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// clientIP ne croit CF-Connecting-IP que si la connexion vient de TRUSTED_PROXY.
func clientIP(r *http.Request) (ip, via string) {
	ip, _, _ = net.SplitHostPort(r.RemoteAddr)
	h := r.Header.Get("CF-Connecting-IP")
	if h == "" {
		return ip, "direct"
	}
	n, err := netip.ParsePrefix(os.Getenv("TRUSTED_PROXY"))
	a, e := netip.ParseAddr(ip)
	real, e2 := netip.ParseAddr(h)
	if err == nil && e == nil && e2 == nil && n.Contains(a.Unmap()) {
		return real.String(), "proxy"
	}
	return ip, "untrusted_proxy" // à ne jamais bannir : c'est le proxy
}

// logAuth : format stable, sans aucune donnée saisie par le client.
func logAuth(r *http.Request, event, kind string) {
	ip, via := clientIP(r)
	line := fmt.Sprintf("%s nasbox %s ip=%s via=%s kind=%s\n", time.Now().Format(time.RFC3339), event, ip, via, kind)
	os.Stdout.WriteString(line)
	f, err := os.OpenFile(env("LOG_FILE", path.Join(env("CONFIG_DIR", "/config"), "auth.log")), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		log.Print(err)
	} else {
		f.WriteString(line)
		f.Close()
	}
	record_(ip, "auth", event, kind, 0)
}

func record_(ip, category, action, target string, status int) {
	db.Exec("INSERT INTO audit(at,ip,category,action,target,status) VALUES(?,?,?,?,?,?)", time.Now().Unix(), ip, category, action, target, status)
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (w *recorder) WriteHeader(s int) { w.status = s; w.ResponseWriter.WriteHeader(s) }

// audit consigne toute requête modifiante (jamais les corps ni les jetons).
func audit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if r.Method == "GET" || r.Method == "HEAD" || strings.HasSuffix(p, "/upload/chunk") || p == "/api/v1/login" {
			next.ServeHTTP(w, r)
			return
		}
		if rest, ok := strings.CutPrefix(p, "/s/"); ok {
			token, tail, _ := strings.Cut(rest, "/")
			p = "/s/" + token[:min(6, len(token))] + "…/" + tail
		}
		for _, k := range []string{"path", "to"} {
			if v := r.URL.Query().Get(k); v != "" {
				p += " " + k + "=" + v
			}
		}
		rec := &recorder{w, 200}
		next.ServeHTTP(rec, r)
		ip, _ := clientIP(r)
		switch rec.status {
		case 401, 404, 405, 429: // sinon un anonyme remplit la base
		default:
			record_(ip, "change", r.Method, p, rec.status)
		}
	})
}

func sessionToken(r *http.Request) string {
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return t
	}
	if c, err := r.Cookie("session"); err == nil {
		return c.Value
	}
	return ""
}

func sessionHours() int {
	if h, _ := strconv.Atoi(setting("session_hours")); h >= 1 && h <= 720 {
		return h
	}
	return 24
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)
var totpMu sync.Mutex

func totpAt(secret string, step int64) string {
	key, _ := b32.DecodeString(secret)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	s := m.Sum(nil)
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[s[19]&15:])&0x7fffffff)%1000000)
}

// checkTOTP tolère ±30 s et refuse de rejouer un code déjà utilisé.
func checkTOTP(secret, code string) bool {
	totpMu.Lock()
	defer totpMu.Unlock()
	last, _ := strconv.ParseInt(setting("totp_last"), 10, 64)
	now := time.Now().Unix() / 30
	for s := now - 1; s <= now+1; s++ {
		if s > last && subtle.ConstantTimeCompare([]byte(totpAt(secret, s)), []byte(code)) == 1 {
			set("totp_last", strconv.FormatInt(s, 10))
			return true
		}
	}
	return false
}

func set(k, v string) { db.Exec("REPLACE INTO settings VALUES(?,?)", k, v) }

func securityInit() {
	db.Exec("CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT)")
	for _, c := range []string{"agent TEXT NOT NULL DEFAULT ''", "ip TEXT NOT NULL DEFAULT ''", "created INTEGER NOT NULL DEFAULT 0", "seen INTEGER NOT NULL DEFAULT 0"} {
		db.Exec("ALTER TABLE tokens ADD COLUMN " + c)
	}
	db.Exec("CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at INTEGER, ip TEXT, category TEXT, action TEXT, target TEXT, status INTEGER)")
	go func() {
		for {
			db.Exec("DELETE FROM audit WHERE at<? OR id<=(SELECT MAX(id) FROM audit)-20000", time.Now().AddDate(0, 0, -90).Unix())
			time.Sleep(24 * time.Hour)
		}
	}()
	// les sessions antérieures (30 jours) sont ramenées à la durée choisie
	db.Exec("UPDATE tokens SET created=? WHERE kind='web' AND created=0", time.Now().Unix())
	capSessions()
	if os.Getenv("TOTP_RESET") == "1" {
		db.Exec("DELETE FROM settings WHERE k IN ('totp_secret','totp_pending','totp_last','email_to','email_pending')")
		db.Exec("DELETE FROM tokens WHERE kind='web'")
		log.Print("2FA désactivée par TOTP_RESET : retire cette variable")
	}
}

func capSessions() {
	s := sessionHours() * 3600
	db.Exec("UPDATE tokens SET expires=MIN(expires,created+?) WHERE kind='web'", s)
}

func securityRoutes(m *http.ServeMux) {
	web := func(route string, h http.HandlerFunc) { m.HandleFunc(route, guard(true, h)) }
	web("GET /api/v1/security", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"totp": setting("totp_secret") != "", "mode": mode2fa(), "email": setting("email_to"), "smtp": os.Getenv("SMTP_HOST") != "", "hours": sessionHours(), "reset": os.Getenv("TOTP_RESET") == "1"})
	})
	web("PUT /api/v1/security", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Hours int }
		if !body(w, r, &in) {
			return
		}
		if in.Hours < 1 || in.Hours > 720 {
			http.Error(w, "entre 1 et 720 heures (30 jours)", 400)
			return
		}
		set("session_hours", strconv.Itoa(in.Hours))
		capSessions()
	})
	// setup, enable, disable : chacun exige le mot de passe
	web("POST /api/v1/totp/{step}", func(w http.ResponseWriter, r *http.Request) {
		if limited(r, "login", 10) {
			http.Error(w, "trop d’essais", 429)
			return
		}
		var in struct{ Password, Code string }
		if !body(w, r, &in) {
			return
		}
		var h string
		db.QueryRow("SELECT hash FROM admin").Scan(&h)
		if !checkPw(in.Password, h) {
			logAuth(r, "auth_failure", "password")
			http.Error(w, "mot de passe incorrect", 403)
			return
		}
		active := setting("totp_secret")
		switch step := r.PathValue("step"); {
		case step == "setup" && mode2fa() == "":
			raw := make([]byte, 20)
			rand.Read(raw)
			s := b32.EncodeToString(raw)
			set("totp_pending", s)
			reply(w, map[string]string{"secret": s, "uri": "otpauth://totp/Nasbox?secret=" + s + "&issuer=Nasbox"})
		case step == "enable" && mode2fa() == "" && checkTOTP(setting("totp_pending"), in.Code):
			set("totp_secret", setting("totp_pending"))
			db.Exec("DELETE FROM settings WHERE k='totp_pending'")
			db.Exec("DELETE FROM tokens WHERE kind='web' AND hash<>?", sha(sessionToken(r)))
		case step == "disable" && active != "" && checkTOTP(active, in.Code):
			db.Exec("DELETE FROM settings WHERE k IN ('totp_secret','totp_pending')")
		default:
			logAuth(r, "auth_failure", "totp")
			http.Error(w, "code incorrect ou action impossible", 403)
		}
	})
	web("GET /api/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		cur := sha(sessionToken(r)) // empreinte hexadécimale : sans risque dans la requête
		rows(w, "SELECT id,kind,name,agent,ip,seen,expires,hash='"+cur+"' FROM tokens WHERE expires=0 OR expires>unixepoch() ORDER BY seen DESC",
			"id", "kind", "name", "agent", "ip", "seen", "expires", "current")
	})
	web("DELETE /api/v1/sessions/{id}", func(_ http.ResponseWriter, r *http.Request) {
		db.Exec("DELETE FROM tokens WHERE id=?", r.PathValue("id"))
	})
	web("GET /api/v1/audit", func(w http.ResponseWriter, r *http.Request) {
		cat := "change"
		if r.URL.Query().Get("category") == "auth" {
			cat = "auth"
		}
		rows(w, "SELECT at,ip,action,target,status FROM audit WHERE category='"+cat+"' ORDER BY id DESC LIMIT 200", "at", "ip", "action", "target", "status")
	})
	extraRoutes(m)
	m.HandleFunc("GET /api/v1/analyze", guard(false, analyze))
}

var analyzeMu sync.Mutex

// analyze mesure à la demande les sous-éléments d'un dossier ; rien n'est conservé.
func analyze(w http.ResponseWriter, r *http.Request) {
	mnt, rel, ok := split(r.URL.Query().Get("path"))
	if !ok {
		http.Error(w, "choisis un dossier", 400)
		return
	}
	if !analyzeMu.TryLock() {
		http.Error(w, "analyse déjà en cours", 429)
		return
	}
	defer analyzeMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	type item struct {
		Name  string `json:"name"`
		Dir   bool   `json:"dir"`
		Size  int64  `json:"size"`
		Files int    `json:"files"`
	}
	sizes := map[string]*item{}
	err := fs.WalkDir(mnt.root.FS(), rel, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return fs.SkipAll
		}
		if p == rel {
			return err
		}
		if err != nil {
			return nil
		}
		sub := p
		if rel != "." {
			sub = strings.TrimPrefix(p, rel+"/")
		}
		name, _, deeper := strings.Cut(sub, "/")
		it := sizes[name]
		if it == nil {
			it = &item{Name: name, Dir: deeper || d.IsDir()}
			sizes[name] = it
		}
		if d.Type().IsRegular() {
			if i, e := d.Info(); e == nil {
				it.Size += i.Size()
				it.Files++
			}
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	out := []*item{}
	for _, v := range sizes {
		out = append(out, v)
	}
	reply(w, map[string]any{"partial": ctx.Err() != nil, "items": out})
}
