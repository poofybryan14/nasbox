package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var (
	opMu     sync.Mutex
	ops      = map[string]context.CancelFunc{} // transferts en cours
	badThumb sync.Map
	partName = regexp.MustCompile(`^\.part-[A-Za-z0-9_-]{12}$`)
)

func startOp(id string) (context.Context, func()) {
	if id == "" {
		id = rnd(8)
	}
	ctx, cancel := context.WithCancel(context.Background()) // survit à une coupure du proxy
	opMu.Lock()
	ops[id] = cancel
	opMu.Unlock()
	return ctx, func() {
		opMu.Lock()
		delete(ops, id)
		opMu.Unlock()
		cancel()
	}
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// copyVerified copie puis relit la destination et compare les SHA-256.
func copyVerified(ctx context.Context, in io.Reader, out *os.File, dst *os.Root, target string) (int64, error) {
	want := sha256.New()
	n, err := io.Copy(out, ctxReader{ctx, io.TeeReader(in, want)})
	err = errors.Join(err, out.Sync())
	unix.Fadvise(int(out.Fd()), 0, 0, unix.FADV_DONTNEED) // relire depuis le disque
	if err = errors.Join(err, out.Close()); err != nil {
		return n, err
	}
	f, err := dst.Open(target)
	if err != nil {
		return n, err
	}
	defer f.Close()
	got := sha256.New()
	if _, err = io.Copy(got, ctxReader{ctx, f}); err == nil && !bytes.Equal(want.Sum(nil), got.Sum(nil)) {
		err = errors.New("empreinte différente")
	}
	return n, err
}

// replace publie from sous to ; l'ancien élément part à la corbeille (jamais effacé).
func replace(root *os.Root, from, to string) error {
	commitMu.Lock()
	defer commitMu.Unlock()
	old := ""
	if _, err := root.Lstat(to); err == nil {
		if old, err = toTrash(root, to); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	err := root.Rename(from, to)
	if err != nil && old != "" {
		root.Rename(old, to)
	}
	return err
}

// toTrash déplace p dans la corbeille du disque et mémorise son origine.
func toTrash(root *os.Root, p string) (string, error) {
	root.Mkdir(trash, 0o755)
	if i, err := root.Lstat(trash); err != nil || !i.IsDir() {
		return "", errors.New("corbeille invalide")
	}
	name := time.Now().Format("20060102-150405") + "-" + rnd(3) + "-" + path.Base(p)
	dest := path.Join(trash, name)
	if err := root.Rename(p, dest); err != nil {
		return "", err
	}
	for _, m := range mounts {
		if m.root == root {
			db.Exec("REPLACE INTO trash_log VALUES(?,?,?)", m.name, name, p)
		}
	}
	return dest, nil
}

// confirmGuard refuse toute action destructrice sans accord explicite et nommé.
func confirmGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want, p := "", r.URL.Path
		switch {
		case r.Method == "DELETE" && strings.HasSuffix(p, "/files"):
			want = "delete"
			if strings.Contains("/"+clean(r.URL.Query().Get("path"))+"/", "/"+trash+"/") {
				want = "purge"
			}
		case r.Method != "GET" && r.URL.Query().Get("overwrite") == "1":
			want = "overwrite"
		case p == "/api/v1/trash/empty" || p == "/api/v1/maintenance/clean" || (r.Method == "DELETE" && p == "/api/v1/thumbs"):
			want = "purge"
		}
		if want != "" && r.Header.Get("X-Confirm") != want {
			http.Error(w, "confirmation explicite requise", 428)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func restore(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	mnt, rel, ok := split(q.Get("path"))
	if !ok || !strings.HasPrefix(rel, trash+"/") {
		http.Error(w, "élément hors corbeille", 400)
		return
	}
	name := strings.TrimPrefix(rel, trash+"/")
	if r.Method == "GET" {
		orig := ""
		if db.QueryRow("SELECT orig FROM trash_log WHERE mount=? AND name=?", mnt.name, name).Scan(&orig) == nil {
			orig = path.Join(mnt.name, orig)
		}
		reply(w, map[string]string{"to": orig})
		return
	}
	dst, to, ok := split(q.Get("to"))
	if !ok || dst != mnt || to == "." || to == trash || strings.HasPrefix(to, trash+"/") {
		http.Error(w, "destination invalide (même disque, hors corbeille)", 400)
		return
	}
	err := mnt.root.MkdirAll(path.Dir(to), 0o755)
	if err == nil && q.Get("overwrite") == "1" {
		err = replace(mnt.root, rel, to)
	} else if err == nil {
		err = commit(mnt.root, rel, to, false)
	}
	if err != nil {
		fail(w, err)
		return
	}
	db.Exec("DELETE FROM trash_log WHERE mount=? AND name=?", mnt.name, name)
}

func emptyTrash(w http.ResponseWriter, r *http.Request) {
	m := mountByName(r.URL.Query().Get("mount"))
	if m == nil {
		http.Error(w, "disque inconnu", 400)
		return
	}
	// un lien symbolique .corbeille viserait de vraies données
	if i, err := m.root.Lstat(trash); err != nil || !i.IsDir() {
		return
	}
	f, err := m.root.Open(trash)
	if err != nil {
		fail(w, err)
		return
	}
	defer f.Close()
	items, err := f.ReadDir(-1)
	for _, e := range items {
		err = errors.Join(err, m.root.RemoveAll(path.Join(trash, e.Name())))
	}
	if err != nil {
		fail(w, err)
		return
	}
	db.Exec("DELETE FROM trash_log WHERE mount=?", m.name)
}

func opsRoutes(m *http.ServeMux) {
	thumbRoutes(m)
	db.Exec("CREATE TABLE IF NOT EXISTS trash_log(mount TEXT, name TEXT, orig TEXT, PRIMARY KEY(mount,name))")
	m.HandleFunc("GET /api/v1/trash/restore", guard(false, restore))
	m.HandleFunc("POST /api/v1/trash/restore", guard(false, restore))
	m.HandleFunc("POST /api/v1/trash/empty", guard(true, emptyTrash))
	m.HandleFunc("POST /api/v1/files/cancel", guard(false, func(_ http.ResponseWriter, r *http.Request) {
		opMu.Lock()
		defer opMu.Unlock()
		if cancel := ops[r.URL.Query().Get("op")]; cancel != nil {
			cancel()
		}
	}))
	m.HandleFunc("POST /api/v1/password", guard(true, func(w http.ResponseWriter, r *http.Request) {
		if limited(r, "login", 10) {
			http.Error(w, "trop d’essais", 429)
			return
		}
		var in struct{ Current, New string }
		if !body(w, r, &in) {
			return
		}
		var h string
		db.QueryRow("SELECT hash FROM admin").Scan(&h)
		if !checkPw(in.Current, h) || len(in.New) < 12 {
			http.Error(w, "mot de passe actuel faux, ou nouveau de moins de 12 caractères", 400)
			return
		}
		if _, err := db.Exec("UPDATE admin SET hash=?", hashPw(in.New)); err != nil {
			fail(w, err)
			return
		}
		db.Exec("DELETE FROM tokens WHERE kind='web' AND hash<>?", sha(sessionToken(r)))
	}))
	// Résidus .part-* de plus de 24 h, uniquement à la demande (réveille les HDD).
	m.HandleFunc("POST /api/v1/maintenance/clean", guard(true, func(w http.ResponseWriter, _ *http.Request) {
		opMu.Lock()
		defer opMu.Unlock() // bloque tout nouveau transfert pendant le nettoyage
		if len(ops) > 0 {
			http.Error(w, "transfert en cours", 409)
			return
		}
		n := 0
		for _, mnt := range mounts {
			var found []string
			fs.WalkDir(mnt.root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
				if err != nil || !partName.MatchString(d.Name()) {
					return nil
				}
				if i, e := d.Info(); e == nil && time.Since(i.ModTime()) > 24*time.Hour {
					found = append(found, p)
				}
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			})
			for _, p := range found {
				if !strings.HasPrefix(p, trash+"/") && mnt.root.RemoveAll(p) == nil {
					n++
				}
			}
		}
		reply(w, map[string]int{"removed": n})
	}))
	// Miniature vidéo à la demande pour l'explorateur ; même cache que Photos.
	m.HandleFunc("GET /api/v1/files/thumb", guard(false, func(w http.ResponseWriter, r *http.Request) {
		mnt, rel, ok := split(r.URL.Query().Get("path"))
		if !ok || !photoExt.MatchString(rel) {
			http.NotFound(w, r)
			return
		}
		i, err := mnt.root.Stat(rel)
		if err != nil || !i.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		name := sha(path.Join(mnt.name, rel) + "\x00" + i.ModTime().String())
		makeThumb(r.Context(), mnt, rel, name, i)
		if _, err := os.Stat(thumbPath(name)); err == nil {
			record(name, path.Join(mnt.name, rel))
		}
		used(thumbPath(name))
		w.Header().Set("Cache-Control", "private, max-age=3600")
		http.ServeFile(w, r, thumbPath(name))
	}))
}

// makeThumb génère une miniature (image ou vidéo) absente du cache, une à la fois.
// Le verrou est libéré avant l'envoi au client.
func makeThumb(ctx context.Context, mnt *mount, rel, name string, i fs.FileInfo) {
	if _, err := os.Stat(thumbPath(name)); err == nil {
		return
	}
	metaMu.Lock()
	defer metaMu.Unlock()
	if _, err := os.Stat(thumbPath(name)); err == nil || ctx.Err() != nil {
		return // déjà faite, ou l'utilisateur a quitté le dossier
	}
	// un échec (fichier illisible, délai dépassé) est retenté après 10 minutes
	if t, bad := badThumb.Load(name); bad && time.Since(t.(time.Time)) < 10*time.Minute {
		return
	}
	os.MkdirAll(path.Dir(thumbPath(name)), 0o700)
	made := ""
	if videoExt.MatchString(rel) {
		made = videoThumb(mnt.root, rel, name)
	} else {
		_, _, _, made = analyse(mnt.root, rel, path.Join(mnt.name, rel), i)
	}
	if made == "" {
		badThumb.Store(name, time.Now())
	}
}

func uploadStatus(w http.ResponseWriter, r *http.Request, a *access, _ string) {
	_, u := find(w, r, a)
	if u == nil {
		return
	}
	u.Lock()
	defer u.Unlock()
	i, err := os.Stat(u.tmp)
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, map[string]int64{"offset": i.Size(), "size": u.size, "chunk": chunkSize})
}
