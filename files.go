package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// access décrit ce qu'une requête a le droit de voir : une racine et des droits.
type access struct {
	root  *os.Root
	mount string
	admin bool
	base  string // chemin de la racine dans /data
	file  string // partage d'un seul fichier
	perms string
	max   int64
	close func()
}

func (a *access) can(p string) bool { return strings.Contains(a.perms, p) }

func (a *access) path(q string) string {
	if a.file != "" {
		return a.file
	}
	p := clean(q)
	if a.admin && a.mount != "" {
		p = clean(strings.TrimPrefix(p, a.mount))
	}
	return p
}

func adminAccess(w http.ResponseWriter, r *http.Request) *access {
	if who(r) == "" {
		http.Error(w, "non autorisé", 401)
		return nil
	}
	a := &access{admin: true, base: ".", perms: "read,upload,modify", close: func() {}}
	q := r.URL.Query().Get("path")
	if m, _, ok := split(q); ok {
		a.root, a.mount = m.root, m.name
	} else if clean(q) != "." {
		http.Error(w, "disque inconnu", 404)
		return nil
	}
	return a
}

func fail(w http.ResponseWriter, err error) {
	var big *http.MaxBytesError
	switch {
	case errors.As(err, &big):
		http.Error(w, "fichier trop volumineux", 413)
	case errors.Is(err, fs.ErrNotExist):
		http.Error(w, "introuvable", 404)
	case errors.Is(err, fs.ErrExist):
		http.Error(w, "existe déjà", 409)
	default:
		http.Error(w, "opération impossible", 400)
	}
}

type entry struct {
	Name string `json:"name"`
	Dir  bool   `json:"dir"`
	Size int64  `json:"size"`
	Time int64  `json:"time"`
	Mount bool  `json:"mount,omitempty"`
}

func fileRoutes(m *http.ServeMux, prefix string, resolve func(http.ResponseWriter, *http.Request) *access) {
	handle := func(route, perm string, h func(http.ResponseWriter, *http.Request, *access, string)) {
		method, suffix, _ := strings.Cut(route, " ")
		m.HandleFunc(method+" "+prefix+suffix, func(w http.ResponseWriter, r *http.Request) {
			a := resolve(w, r)
			if a == nil {
				return
			}
			defer a.close()
			if a.root == nil { // racine virtuelle : la liste des disques
				if route == "GET /files" {
					listMounts(w)
				} else {
					http.Error(w, "choisis d’abord un disque", 403)
				}
				return
			}
			if perm != "" && !a.can(perm) {
				http.Error(w, "action interdite", 403)
				return
			}
			// .part-* est réservé aux fichiers temporaires, masqués dans la liste
			q := r.URL.Query()
			if method != "GET" && method != "DELETE" && (strings.HasPrefix(path.Base(q.Get("path")), ".part-") || strings.HasPrefix(path.Base(q.Get("to")), ".part-")) {
				http.Error(w, "nom réservé", 403)
				return
			}
			h(w, r, a, a.path(q.Get("path")))
		})
	}
	handle("GET /files", "read", list)
	handle("GET /files/content", "read", download)
	handle("PUT /files/content", "", upload)
	handle("POST /files/upload/init", "", uploadInit)
	handle("PUT /files/upload/chunk", "", uploadChunk)
	handle("GET /files/upload/status", "", uploadStatus)
	handle("POST /files/upload/complete", "", uploadComplete)
	handle("DELETE /files/upload", "", uploadAbort)
	if prefix == "/api/v1" {
		m.HandleFunc("GET /api/v1/stats", guard(false, stats))
		noteRoutes(m)
		photoRoutes(m)
		opsRoutes(m)
	}
	handle("POST /files/mkdir", "upload", func(w http.ResponseWriter, _ *http.Request, a *access, p string) {
		if a.file != "" {
			http.Error(w, "action interdite", 403)
		} else if err := a.root.Mkdir(p, 0o755); err != nil {
			fail(w, err)
		}
	})
	transfer := func(copyOnly bool) func(http.ResponseWriter, *http.Request, *access, string) {
		return func(w http.ResponseWriter, r *http.Request, a *access, p string) {
			q := r.URL.Query().Get("to")
			dst, to, dm := a.root, a.path(q), a.mount
			if a.admin {
				m, rel, ok := split(q)
				if !ok {
					http.Error(w, "destination invalide", 400)
					return
				}
				dst, to, dm = m.root, rel, m.name
			}
			if a.file != "" || p == "." || to == "." || (dm == a.mount && (to == p || strings.HasPrefix(to, p+"/"))) {
				http.Error(w, "impossible de placer un élément dans lui-même", 403)
				return
			}
			over := a.admin && r.URL.Query().Get("overwrite") == "1"
			// remplacer un parent de la source la mettrait à la corbeille
			if over && dm == a.mount && strings.HasPrefix(p, to+"/") {
				http.Error(w, "impossible de remplacer un dossier qui contient la source", 403)
				return
			}
			ctx, done := startOp(r.URL.Query().Get("op"))
			defer done()
			publish := func(root *os.Root, from, to string) error { return commit(root, from, to, false) }
			if over {
				publish = replace
			}
			if _, err := dst.Lstat(to); err == nil && !over {
				fail(w, fs.ErrExist)
				return
			}
			var err error = syscall.EXDEV
			if dm == a.mount && !copyOnly {
				err = publish(a.root, p, to)
			}
			if errors.Is(err, syscall.EXDEV) {
				err = copyTree(ctx, a.root, p, dst, to, !copyOnly, publish)
			}
			if err == nil && over {
				dropShares(dm, to)
				purgeIndex(path.Join(dm, to))
			}
			if err != nil {
				fail(w, err)
			} else if !copyOnly {
				dropShares(a.mount, path.Join(a.base, p))
			}
		}
	}
	handle("POST /files/move", "modify", transfer(false))
	if prefix == "/api/v1" {
		handle("POST /files/copy", "upload", transfer(true))
		handle("GET /files/meta", "read", fileMeta)
		m.HandleFunc("GET /api/v1/search", guard(false, search))
	}
	// Suppression : vers .corbeille ; définitive seulement depuis la corbeille.
	handle("DELETE /files", "modify", func(w http.ResponseWriter, r *http.Request, a *access, p string) {
		if a.file != "" || p == "." || r.URL.Query().Get("path") == "" {
			http.Error(w, "action interdite", 403)
			return
		}
		root, full := mountByName(a.mount).root, path.Join(a.base, p)
		var err error
		if full == trash || strings.HasPrefix(full, trash+"/") {
			if who(r) != "web" { // un jeton API ne détruit jamais définitivement
				http.Error(w, "purge réservée à une session web", 403)
				return
			}
			err = root.RemoveAll(full)
		} else {
			_, err = toTrash(root, full)
		}
		if err != nil {
			fail(w, err)
			return
		}
		dropShares(a.mount, full)
		purgeIndex(path.Join(a.mount, full))
	})
}

const trash = ".corbeille"

var commitMu sync.Mutex

// commit renomme sans jamais écraser, sauf remplacement demandé.
func commit(root *os.Root, from, to string, over bool) error {
	commitMu.Lock()
	defer commitMu.Unlock()
	if !over {
		if _, err := root.Lstat(to); err == nil {
			return fs.ErrExist
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return root.Rename(from, to)
}

// Un partage ne doit pas suivre un nouveau fichier créé au même chemin.
func dropShares(mount, p string) {
	db.Exec("DELETE FROM shares WHERE mount=?2 AND (path=?1 OR substr(path,1,length(?1)+1)=?1||'/')", p, mount)
}

func list(w http.ResponseWriter, _ *http.Request, a *access, p string) {
	if a.admin {
		visit(path.Join(a.mount, p))
	}
	out := []entry{}
	add := func(name, full string) {
		if i, err := a.root.Stat(full); err == nil { // ignore les liens sortant de la racine
			out = append(out, entry{Name: name, Dir: i.IsDir(), Size: i.Size(), Time: i.ModTime().Unix()})
		}
	}
	if a.file != "" {
		add(a.file, a.file)
	} else {
		f, err := a.root.Open(p)
		if err != nil {
			fail(w, err)
			return
		}
		defer f.Close()
		items, err := f.ReadDir(-1)
		if err != nil {
			fail(w, err)
			return
		}
		for _, e := range items {
			if !strings.HasPrefix(e.Name(), ".part-") {
				add(e.Name(), path.Join(p, e.Name()))
			}
		}
	}
	reply(w, out)
}

func download(w http.ResponseWriter, r *http.Request, a *access, p string) {
	i, err := a.root.Stat(p)
	if err != nil || !i.Mode().IsRegular() {
		http.Error(w, "introuvable", 404)
		return
	}
	f, err := a.root.Open(p)
	if err != nil {
		fail(w, err)
		return
	}
	defer f.Close()
	disp := "attachment"
	kind, _, _ := strings.Cut(mime.TypeByExtension(path.Ext(p)), "/")
	if r.URL.Query().Has("inline") && (kind == "image" || kind == "video" || kind == "audio" || strings.ToLower(path.Ext(p)) == ".txt") {
		disp = "inline"
	}
	w.Header().Set("Content-Disposition", mime.FormatMediaType(disp, map[string]string{"filename": path.Base(p)}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("ETag", fmt.Sprintf(`"%x-%x"`, i.Size(), i.ModTime().UnixNano())) // reprise If-Range
	http.ServeContent(w, r, path.Base(p), i.ModTime(), f) // streaming + reprise (Range)
}

// upload : corps brut -> tampon SSD -> fichier partiel sur HDD -> renommage atomique.
func upload(w http.ResponseWriter, r *http.Request, a *access, p string) {
	over := r.URL.Query().Get("overwrite") == "1"
	if (over && !a.can("modify")) || (!over && !a.can("upload")) || p == "." {
		http.Error(w, "action interdite", 403)
		return
	}
	if i, err := a.root.Lstat(p); err == nil && (!over || !i.Mode().IsRegular()) {
		fail(w, fs.ErrExist)
		return
	}
	limit := freeCache()
	if a.max > 0 {
		limit = min(limit, a.max)
	}
	src := http.MaxBytesReader(w, r.Body, limit) // ne jamais remplir le SSD
	tmp, err := os.CreateTemp(tmpDir, "up-*")
	if err != nil {
		fail(w, err)
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err = io.Copy(tmp, src); err == nil {
		_, err = tmp.Seek(0, io.SeekStart)
	}
	if err != nil {
		fail(w, err)
		return
	}
	if err = place(a, p, tmp, over); err != nil {
		fail(w, err)
	}
}

// place copie le tampon (SSD) vers un fichier partiel (HDD) puis renomme atomiquement.
func place(a *access, p string, tmp io.Reader, over bool) error {
	part := path.Join(path.Dir(p), ".part-"+rnd(9))
	out, err := a.root.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer a.root.Remove(part) // sans effet après un renommage réussi
	if i, e := a.root.Lstat(p); e == nil {
		out.Chmod(i.Mode().Perm()) // garde les permissions du fichier remplacé
	}
	_, err = io.Copy(out, tmp)
	if err = errors.Join(err, out.Sync(), out.Close()); err != nil {
		return err
	}
	if over { // l'ancienne version part à la corbeille du disque, partages compris
		return replace(mountByName(a.mount).root, path.Join(a.base, part), path.Join(a.base, p))
	}
	return commit(a.root, part, p, false)
}

const chunkSize = 16 << 20

type pending struct {
	sync.Mutex
	scope, base, path, tmp string
	size                   int64
	over                   bool
	last                   time.Time
}

var (
	upMu    sync.Mutex
	uploads = map[string]*pending{}
)

// freeCache : place disponible sur le SSD, moins 512 Mio réservés à SQLite.
func freeCache() int64 {
	var st syscall.Statfs_t
	if syscall.Statfs(tmpDir, &st) != nil {
		return 0
	}
	return max(0, int64(st.Bavail*uint64(st.Bsize))-512<<20)
}

func canWrite(w http.ResponseWriter, a *access, p string, over bool) bool {
	if (over && !a.can("modify")) || (!over && !a.can("upload")) || p == "." {
		http.Error(w, "action interdite", 403)
		return false
	}
	if i, err := a.root.Lstat(p); err == nil && (!over || !i.Mode().IsRegular()) {
		fail(w, fs.ErrExist)
		return false
	}
	return true
}

func uploadInit(w http.ResponseWriter, r *http.Request, a *access, p string) {
	over := r.URL.Query().Get("overwrite") == "1"
	size, err := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
	if !canWrite(w, a, p, over) {
		return
	}
	if err != nil || size < 0 || (a.max > 0 && size > a.max) {
		http.Error(w, "taille refusée", 413)
		return
	}
	if size > freeCache() {
		http.Error(w, "cache SSD insuffisant", 507)
		return
	}
	upMu.Lock()
	defer upMu.Unlock()
	n := 0
	for _, u := range uploads {
		if u.scope == r.PathValue("token") {
			n++
		}
	}
	if len(uploads) >= 20 || (r.PathValue("token") != "" && n >= 3) {
		http.Error(w, "trop d’envois en cours", 429)
		return
	}
	f, err := os.CreateTemp(tmpDir, "ch-*")
	if err != nil {
		fail(w, err)
		return
	}
	f.Close()
	id := rnd(18)
	uploads[id] = &pending{scope: r.PathValue("token"), base: a.mount + "\x00" + a.base, path: p, tmp: f.Name(), size: size, over: over, last: time.Now()}
	reply(w, map[string]any{"id": id, "chunk": chunkSize})
}

// find retrouve un envoi appartenant à la même portée (admin ou même partage).
func find(w http.ResponseWriter, r *http.Request, a *access) (string, *pending) {
	id := r.URL.Query().Get("id")
	upMu.Lock()
	u := uploads[id]
	upMu.Unlock()
	if u == nil || u.scope != r.PathValue("token") || u.base != a.mount+"\x00"+a.base || (a.file != "" && u.path != a.file) {
		http.Error(w, "envoi inconnu", 404)
		return "", nil
	}
	if !(u.over && a.can("modify") || !u.over && a.can("upload")) {
		http.Error(w, "action interdite", 403)
		return "", nil
	}
	return id, u
}

func uploadChunk(w http.ResponseWriter, r *http.Request, a *access, _ string) {
	_, u := find(w, r, a)
	if u == nil {
		return
	}
	u.Lock()
	defer u.Unlock()
	f, err := os.OpenFile(u.tmp, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fail(w, err)
		return
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		fail(w, err)
		return
	}
	u.last = time.Now()
	if r.URL.Query().Get("offset") != strconv.FormatInt(i.Size(), 10) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(409) // le client reprend à la bonne position
		reply(w, map[string]int64{"offset": i.Size()})
		return
	}
	if _, err = io.Copy(f, http.MaxBytesReader(w, r.Body, min(chunkSize, u.size-i.Size()))); err != nil {
		fail(w, err)
	}
}

func uploadComplete(w http.ResponseWriter, r *http.Request, a *access, _ string) {
	id, u := find(w, r, a)
	if u == nil {
		return
	}
	u.Lock()
	defer u.Unlock()
	f, err := os.Open(u.tmp)
	if err != nil {
		fail(w, err)
		return
	}
	defer f.Close()
	if i, err := f.Stat(); err != nil || i.Size() != u.size {
		http.Error(w, "envoi incomplet", 409)
		return
	}
	if !canWrite(w, a, u.path, u.over) {
		return
	}
	if err = place(a, u.path, f, u.over); err != nil {
		fail(w, err)
		return
	}
	os.Remove(u.tmp)
	upMu.Lock()
	delete(uploads, id)
	upMu.Unlock()
}

func uploadAbort(w http.ResponseWriter, r *http.Request, a *access, _ string) {
	id, u := find(w, r, a)
	if u == nil {
		return
	}
	u.Lock()
	defer u.Unlock()
	os.Remove(u.tmp)
	upMu.Lock()
	delete(uploads, id)
	upMu.Unlock()
}

// Purge chaque heure les envois abandonnés depuis 6 h.
func init() {
	go func() {
		for range time.Tick(time.Hour) {
			upMu.Lock()
			for id, u := range uploads {
				if u.TryLock() {
					if time.Since(u.last) > 6*time.Hour {
						os.Remove(u.tmp)
						delete(uploads, id)
					}
					u.Unlock()
				}
			}
			upMu.Unlock()
		}
	}()
}
