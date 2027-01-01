package main

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

//go:embed qrcode.js
var qrJS []byte

const defaultIcon = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="5" fill="#18223a"/><path fill="#4a9eff" d="M4 7h6l2 2h8v9H4z"/></svg>`

var (
	mailMu     sync.Mutex
	mailHour   int64
	mailCount  int
	errTooSoon = errors.New("code déjà envoyé : patiente avant de redemander")
)

func mode2fa() string {
	if setting("totp_secret") != "" {
		return "totp"
	}
	if setting("email_to") != "" {
		return "email"
	}
	return ""
}

// sendMail exige TLS (STARTTLS ou implicite) ; identifiants via l'environnement.
func sendMail(to, subject, text string) error {
	host, from := os.Getenv("SMTP_HOST"), env("SMTP_FROM", os.Getenv("SMTP_USER"))
	f, err := mail.ParseAddress(from)
	if host == "" || err != nil {
		return errors.New("SMTP non configuré")
	}
	pw := os.Getenv("SMTP_PASSWORD")
	if file := os.Getenv("SMTP_PASSWORD_FILE"); file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		pw = strings.TrimSpace(string(b))
	}
	conf := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	implicit := os.Getenv("SMTP_TLS") == "tls"
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, env("SMTP_PORT", "587")), 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if implicit {
		conn = tls.Client(conn, conf)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	if !implicit {
		if err = c.StartTLS(conf); err != nil {
			return err
		}
	}
	if u := os.Getenv("SMTP_USER"); u != "" {
		if err = c.Auth(smtp.PlainAuth("", u, pw, host)); err != nil {
			return err
		}
	}
	if err = errors.Join(c.Mail(f.Address), c.Rcpt(to)); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n", f.String(), to, subject, time.Now().Format(time.RFC1123Z), text)
	if err = w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// issueCode : 6 chiffres, 10 min, 60 s entre deux envois, 10 envois par heure.
func issueCode(purpose, to string) error {
	mailMu.Lock()
	defer mailMu.Unlock()
	now := time.Now().Unix()
	var sent int64
	db.QueryRow("SELECT sent FROM email_codes WHERE purpose=?", purpose).Scan(&sent)
	if now-sent < 60 {
		return errTooSoon
	}
	if h := now / 3600; h != mailHour {
		mailHour, mailCount = h, 0
	}
	if mailCount >= 10 {
		return errTooSoon
	}
	mailCount++
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return err
	}
	code, salt := fmt.Sprintf("%06d", n), rnd(16)
	if err = sendMail(to, "Code de connexion Nasbox", "Ton code : "+code+"\r\nValable 10 minutes."); err != nil {
		log.Print("SMTP : ", err)
		return errors.New("envoi de l’e-mail impossible (voir les logs)")
	}
	_, err = db.Exec("REPLACE INTO email_codes VALUES(?,?,?,0,?)", purpose, salt+"$"+sha(salt+code), now+600, now)
	return err
}

// checkCode : 5 essais au plus, usage unique.
func checkCode(purpose, code string) bool {
	mailMu.Lock()
	defer mailMu.Unlock()
	var stored string
	if db.QueryRow("SELECT hash FROM email_codes WHERE purpose=? AND expires>? AND tries<5", purpose, time.Now().Unix()).Scan(&stored) != nil {
		return false
	}
	db.Exec("UPDATE email_codes SET tries=tries+1 WHERE purpose=?", purpose)
	salt, want, _ := strings.Cut(stored, "$")
	if subtle.ConstantTimeCompare([]byte(sha(salt+code)), []byte(want)) != 1 {
		return false
	}
	// on garde la ligne (délai de renvoi) mais le code n'est plus valable
	db.Exec("UPDATE email_codes SET expires=0 WHERE purpose=?", purpose)
	return true
}

func secondFactor(w http.ResponseWriter, r *http.Request, code string) bool {
	mode, msg := mode2fa(), "code à 6 chiffres requis"
	switch {
	case mode == "":
		return true
	case mode == "totp" && code != "" && checkTOTP(setting("totp_secret"), code):
		return true
	case mode == "email" && code != "" && checkCode("login", code):
		return true
	case mode == "email" && code == "":
		if err := issueCode("login", setting("email_to")); err != nil {
			msg = err.Error()
		} else {
			msg = "code envoyé par e-mail (valable 10 min ; valide à vide après 60 s pour renvoyer)"
		}
	}
	if code != "" {
		logAuth(r, "auth_failure", mode)
		msg = "code incorrect, expiré ou déjà utilisé"
	}
	w.Header().Set("X-TOTP", "required")
	w.Header().Set("X-2FA", mode)
	http.Error(w, msg, 401)
	return false
}

// emailSteps : send (envoie un code), enable, disable. Le mot de passe est toujours exigé.
func emailSteps(w http.ResponseWriter, r *http.Request) {
	if limited(r, "login", 10) {
		http.Error(w, "trop d’essais", 429)
		return
	}
	var in struct{ Password, Code, To string }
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
	mode, step := mode2fa(), r.PathValue("step")
	switch {
	case step == "send" && mode == "email":
		if err := issueCode("manage", setting("email_to")); err != nil {
			http.Error(w, err.Error(), 429)
		}
	case step == "send" && mode == "":
		a, err := mail.ParseAddress(in.To)
		if err != nil {
			http.Error(w, "adresse invalide", 400)
			return
		}
		set("email_pending", a.Address)
		db.Exec("DELETE FROM email_codes WHERE purpose='enable' AND sent<?", time.Now().Unix()-60)
		if err := issueCode("enable", a.Address); err != nil {
			db.Exec("DELETE FROM settings WHERE k='email_pending'")
			http.Error(w, err.Error(), 502)
		}
	case step == "enable" && mode == "" && setting("email_pending") != "" && checkCode("enable", in.Code):
		set("email_to", setting("email_pending"))
		db.Exec("DELETE FROM tokens WHERE kind='web' AND hash<>?", sha(sessionToken(r)))
	case step == "disable" && mode == "email" && checkCode("manage", in.Code):
		db.Exec("DELETE FROM settings WHERE k IN ('email_to','email_pending')")
	default:
		logAuth(r, "auth_failure", "email")
		http.Error(w, "code incorrect ou action impossible", 403)
	}
}

func iconPath() string { return path.Join(env("CONFIG_DIR", "/config"), "favicon") }

func favicon(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if b, err := os.ReadFile(iconPath()); err == nil {
		w.Header().Set("Content-Type", http.DetectContentType(b))
		w.Write(b)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	io.WriteString(w, defaultIcon)
}

func extraRoutes(m *http.ServeMux) {
	db.Exec("CREATE TABLE IF NOT EXISTS email_codes(purpose TEXT PRIMARY KEY, hash TEXT, expires INTEGER, tries INTEGER, sent INTEGER)")
	m.HandleFunc("POST /api/v1/email2fa/{step}", guard(true, emailSteps))
	m.HandleFunc("GET /favicon", favicon)
	m.HandleFunc("GET /s/{token}/favicon", favicon)
	m.HandleFunc("GET /qr.js", guard(true, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write(qrJS)
	}))
	m.HandleFunc("PUT /api/v1/favicon", guard(true, func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if err != nil {
			fail(w, err)
			return
		}
		switch http.DetectContentType(b) { // pas de SVG : il peut contenir du script
		case "image/png", "image/x-icon", "image/jpeg", "image/gif", "image/webp":
		default:
			http.Error(w, "PNG, ICO, JPEG, GIF ou WebP uniquement", 400)
			return
		}
		if err = os.WriteFile(iconPath()+".tmp", b, 0o600); err == nil {
			err = os.Rename(iconPath()+".tmp", iconPath())
		}
		if err != nil {
			fail(w, err)
		}
	}))
	m.HandleFunc("DELETE /api/v1/favicon", guard(true, func(_ http.ResponseWriter, _ *http.Request) {
		os.Remove(iconPath())
	}))
}
