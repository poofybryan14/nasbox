package main

import (
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

var verified sync.Map // évite de recalculer Argon2 à chaque requête

func shareAccess(w http.ResponseWriter, r *http.Request) *access {
	w.Header().Set("Cache-Control", "no-store")
	if limited(r, "share", 300) {
		http.Error(w, "trop de requêtes", 429)
		return nil
	}
	var mn, p, perms, pw string
	var max int64
	token := r.PathValue("token")
	err := db.QueryRow("SELECT mount,path,perms,pw,max FROM shares WHERE token=? AND (expires=0 OR expires>?)", token, time.Now().Unix()).Scan(&mn, &p, &perms, &pw, &max)
	m := mountByName(mn)
	if err != nil || m == nil {
		http.Error(w, "lien inconnu ou expiré", 404)
		return nil
	}
	if pw != "" {
		_, given, ok := r.BasicAuth()
		key := sha(token + "\x00" + given + "\x00" + pw)
		if _, known := verified.Load(key); !known {
			if ok && limited(r, "sharepw", 10) {
				http.Error(w, "trop d’essais", 429)
				return nil
			}
			if !ok || !checkPw(given, pw) {
				if ok {
					logAuth(r, "auth_failure", "share")
				}
				w.Header().Set("WWW-Authenticate", `Basic realm="Partage", charset="UTF-8"`)
				http.Error(w, "mot de passe requis", 401)
				return nil
			}
			verified.Store(key, true)
		}
	}
	a := &access{mount: mn, base: p, perms: perms, max: max}
	i, err := m.root.Stat(p)
	dir, file := p, ""
	if err == nil && !i.IsDir() {
		dir, file = path.Dir(p), path.Base(p)
		// un lien symbolique ne doit pas élargir un partage de fichier
		if l, e := m.root.Lstat(p); e != nil || !l.Mode().IsRegular() {
			err = os.ErrNotExist
		}
		a.base = dir
	}
	if err == nil {
		a.root, err = m.root.OpenRoot(dir) // confine aussi les liens symboliques
	}
	if err != nil {
		fail(w, err)
		return nil
	}
	a.file = file
	a.close = func() { a.root.Close() }
	return a
}

func createShare(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Path, Perms, Password string
		Hours, MaxMB          int64
	}
	if !body(w, r, &in) {
		return
	}
	m, p, ok := split(in.Path)
	if ok {
		_, err := m.root.Stat(p)
		ok = err == nil && p != "."
	}
	if !ok {
		http.Error(w, "choisis un fichier ou dossier", 400)
		return
	}
	var perms []string
	for _, x := range []string{"read", "upload", "modify"} {
		if strings.Contains(in.Perms, x) {
			perms = append(perms, x)
		}
	}
	if len(perms) == 0 {
		http.Error(w, "aucun droit", 400)
		return
	}
	var exp int64
	if in.Hours > 0 {
		exp = time.Now().Unix() + in.Hours*3600
	}
	pw := ""
	if in.Password != "" {
		pw = hashPw(in.Password)
	}
	t := rnd(24)
	if _, err := db.Exec("INSERT INTO shares(mount,token,path,perms,expires,pw,max) VALUES(?,?,?,?,?,?,?)", m.name, t, p, strings.Join(perms, ","), exp, pw, max(in.MaxMB, 0)<<20); err != nil {
		fail(w, err)
		return
	}
	reply(w, map[string]string{"url": "/s/" + t})
}

func rows(w http.ResponseWriter, query string, keys ...string) {
	rs, err := db.Query(query)
	if err != nil {
		fail(w, err)
		return
	}
	defer rs.Close()
	out := []map[string]any{}
	for rs.Next() {
		v := make([]any, len(keys))
		ptr := make([]any, len(keys))
		for i := range v {
			ptr[i] = &v[i]
		}
		if rs.Scan(ptr...) == nil {
			m := map[string]any{}
			for i, k := range keys {
				m[k] = v[i]
			}
			out = append(out, m)
		}
	}
	reply(w, out)
}
func listTokens(w http.ResponseWriter, _ *http.Request) {
	rows(w, "SELECT id,name FROM tokens WHERE kind='api'", "id", "name")
}
func listShares(w http.ResponseWriter, _ *http.Request) {
	rows(w, "SELECT id,token,CASE mount WHEN '' THEN path ELSE mount||'/'||path END,perms,expires FROM shares", "id", "token", "path", "perms", "expires")
}
