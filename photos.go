package main

import (
	"image"
	"image/jpeg"
	_ "image/png"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/rwcarlsen/goexif/exif"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

var (
	indexing  atomic.Bool
	scanned   atomic.Int64
	thumbName = regexp.MustCompile(`^[0-9a-f]{64}$`)
	photoExt  = regexp.MustCompile(`(?i)\.(jpe?g|png|webp|mp4|webm|mov|m4v|mkv)$`)
)

type photo struct {
	size, mtime int64
	thumb       string
	probed      int
}

func thumbPath(h string) string { return path.Join(env("CACHE_DIR", "/cache"), "thumbs", h+".jpg") }

func under(p string, folders []string) bool {
	for _, f := range folders {
		if f == "." || p == f || strings.HasPrefix(p, f+"/") {
			return true
		}
	}
	return false
}

func folderList() (out []string) {
	rs, err := db.Query("SELECT path FROM photo_folders")
	if err != nil {
		return
	}
	defer rs.Close()
	for rs.Next() {
		var p string
		if rs.Scan(&p) == nil {
			out = append(out, p)
		}
	}
	return
}

// known charge l'index en mémoire (une seule connexion SQLite : on ferme avant d'écrire).
func known() map[string]photo {
	out := map[string]photo{}
	rs, err := db.Query("SELECT path,size,mtime,thumb,probed FROM photos")
	if err != nil {
		return out
	}
	defer rs.Close()
	for rs.Next() {
		var p string
		var v photo
		if rs.Scan(&p, &v.size, &v.mtime, &v.thumb, &v.probed) == nil {
			out[p] = v
		}
	}
	return out
}

func forget(p string, v photo) {
	db.Exec("DELETE FROM photos WHERE path=?", p)
	if v.thumb != "" {
		os.Remove(thumbPath(v.thumb))
	}
}

// index parcourt les dossiers surveillés, un fichier à la fois.
func index() {
	defer indexing.Store(false)
	os.MkdirAll(path.Dir(thumbPath("x")), 0o700)
	folders, old, seen := folderList(), known(), map[string]bool{}
	var complete []string
	for _, folder := range folders {
		m, rel, ok := split(folder)
		if !ok {
			continue
		}
		broken := false
		fs.WalkDir(m.root.FS(), rel, func(n string, d fs.DirEntry, err error) error {
			if err != nil {
				broken = true
				return nil
			}
			if d.IsDir() && d.Name() == trash {
				return fs.SkipDir
			}
			full := path.Join(m.name, n)
			if !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".part-") || !photoExt.MatchString(n) || seen[full] {
				return nil
			}
			i, err := d.Info()
			if err != nil {
				broken = true
				return nil
			}
			seen[full] = true
			scanned.Add(1)
			o, ok := old[full]
			if ok && o.size == i.Size() && o.mtime == i.ModTime().Unix() && (o.probed == 1 && o.thumb != "" || !videoExt.MatchString(n)) {
				if _, e := os.Stat(thumbPath(o.thumb)); o.thumb == "" || e == nil {
					return nil
				}
			}
			taken, w, h, thumb := analyse(m.root, n, full, i)
			if videoExt.MatchString(n) {
				thumb = videoThumb(m.root, n, sha(full+"\x00"+i.ModTime().String()))
			}
			if o.thumb != "" && o.thumb != thumb {
				os.Remove(thumbPath(o.thumb))
			}
			db.Exec("REPLACE INTO photos(path,size,mtime,taken,w,h,thumb,probed) VALUES(?,?,?,?,?,?,?,?)", full, i.Size(), i.ModTime().Unix(), taken, w, h, thumb, thumb != "" || !videoExt.MatchString(n))
			return nil
		})
		if !broken { // disque absent ou illisible : on ne purge rien
			complete = append(complete, folder)
		}
	}
	for p, v := range old {
		if !seen[p] && (under(p, complete) || !under(p, folders)) {
			forget(p, v)
		}
	}
}

func analyse(root *os.Root, n, full string, i fs.FileInfo) (taken int64, w, h int, thumb string) {
	taken = i.ModTime().Unix()
	defer func() {
		if recover() != nil { // fichier image corrompu
			thumb = ""
		}
	}()
	f, err := root.Open(n)
	if err != nil {
		return
	}
	defer f.Close()
	cfg, _, err := image.DecodeConfig(f)
	if err != nil || cfg.Width*cfg.Height > 64_000_000 {
		return // vidéo, format inconnu ou image géante
	}
	w, h = cfg.Width, cfg.Height
	orient := 1
	f.Seek(0, io.SeekStart)
	if x, err := exif.Decode(f); err == nil {
		if t, err := x.DateTime(); err == nil {
			taken = t.Unix()
		}
		if tag, err := x.Get(exif.Orientation); err == nil {
			if v, err := tag.Int(0); err == nil {
				orient = v
			}
		}
	}
	f.Seek(0, io.SeekStart)
	src, _, err := image.Decode(f)
	if err != nil {
		return
	}
	px, quality, _ := preset()
	k := max(1, float64(max(w, h))/px)
	small := image.NewRGBA(image.Rect(0, 0, max(1, int(float64(w)/k)), max(1, int(float64(h)/k))))
	draw.Draw(small, small.Bounds(), image.White, image.Point{}, draw.Src)
	draw.ApproxBiLinear.Scale(small, small.Bounds(), src, src.Bounds(), draw.Over, nil)
	name := sha(full + "\x00" + i.ModTime().String())
	out, err := os.Create(thumbPath(name))
	if err != nil {
		return
	}
	err = jpeg.Encode(out, rotate(small, orient), &jpeg.Options{Quality: quality})
	if e := out.Close(); err == nil && e == nil {
		thumb = name
	}
	if orient >= 5 {
		w, h = h, w
	}
	return
}

// rotate applique l'orientation EXIF.
func rotate(s *image.RGBA, o int) *image.RGBA {
	if o < 2 || o > 8 {
		return s
	}
	w, h := s.Rect.Dx(), s.Rect.Dy()
	r := image.Rect(0, 0, w, h)
	if o >= 5 {
		r = image.Rect(0, 0, h, w)
	}
	d := image.NewRGBA(r)
	for y := range h {
		for x := range w {
			p := [...]image.Point{{w - 1 - x, y}, {w - 1 - x, h - 1 - y}, {x, h - 1 - y}, {y, x}, {h - 1 - y, x}, {h - 1 - y, w - 1 - x}, {y, w - 1 - x}}[o-2]
			d.SetRGBA(p.X, p.Y, s.RGBAAt(x, y))
		}
	}
	return d
}

func photoRoutes(m *http.ServeMux) {
	db.Exec("CREATE TABLE IF NOT EXISTS photos(path TEXT PRIMARY KEY, size INTEGER, mtime INTEGER, taken INTEGER, w INTEGER, h INTEGER, thumb TEXT)")
	db.Exec("ALTER TABLE photos ADD COLUMN probed INTEGER NOT NULL DEFAULT 0")
	handle := func(route string, h http.HandlerFunc) { m.HandleFunc(route, guard(false, h)) }
	handle("GET /api/v1/photos", func(w http.ResponseWriter, _ *http.Request) {
		rows(w, "SELECT path,size,taken,w,h,thumb FROM photos ORDER BY taken DESC", "path", "size", "taken", "w", "h", "thumb")
	})
	handle("GET /api/v1/photos/folders", func(w http.ResponseWriter, _ *http.Request) {
		rows(w, "SELECT id,path FROM photo_folders ORDER BY path", "id", "path")
	})
	handle("POST /api/v1/photos/folders", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Path string }
		if !body(w, r, &in) {
			return
		}
		p := clean(in.Path)
		mnt, rel, ok := split(p)
		if ok {
			i, err := mnt.root.Stat(rel)
			ok = err == nil && i.IsDir()
		}
		if !ok {
			http.Error(w, "dossier introuvable", 400)
		} else if _, err := db.Exec("INSERT INTO photo_folders(path) VALUES(?)", p); err != nil {
			http.Error(w, "dossier déjà surveillé", 409)
		}
	})
	handle("DELETE /api/v1/photos/folders/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !indexing.CompareAndSwap(false, true) {
			http.Error(w, "indexation en cours", 409)
			return
		}
		defer indexing.Store(false)
		db.Exec("DELETE FROM photo_folders WHERE id=?", r.PathValue("id"))
		folders := folderList()
		for p, v := range known() {
			if !under(p, folders) {
				forget(p, v) // index et miniature seulement, jamais l'original
			}
		}
	})
	handle("GET /api/v1/photos/index", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"running": indexing.Load(), "count": scanned.Load()})
	})
	handle("POST /api/v1/photos/index", func(w http.ResponseWriter, _ *http.Request) {
		if indexing.CompareAndSwap(false, true) {
			scanned.Store(0)
			go index()
		}
	})
	handle("GET /api/v1/photos/thumb/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if !thumbName.MatchString(name) {
			http.NotFound(w, r)
			return
		}
		used(thumbPath(name))
		w.Header().Set("Cache-Control", "private, max-age=86400")
		http.ServeFile(w, r, thumbPath(name))
	})
}

// purgeIndex retire de la galerie un fichier ou dossier mis à la corbeille.
func purgeIndex(p string) {
	for k, v := range known() {
		if under(k, []string{p}) {
			forget(k, v)
		}
	}
}
