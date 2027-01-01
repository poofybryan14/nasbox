package main

import (
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

// preset : largeur max, qualité JPEG (images), qualité ffmpeg (vidéos, plus bas = mieux).
func preset() (px float64, jpegQ int, ffQ string) {
	switch setting("thumb_quality") {
	case "eco":
		return 240, 60, "10"
	case "high":
		return 640, 85, "3"
	}
	return 360, 75, "5"
}

func thumbDir() string { return path.Dir(thumbPath("x")) }

// eachThumb ne lit que le cache SSD, jamais les HDD.
func eachThumb(f func(p string, i os.FileInfo)) {
	items, _ := os.ReadDir(thumbDir())
	for _, e := range items {
		if i, err := e.Info(); err == nil && i.Mode().IsRegular() {
			f(path.Join(thumbDir(), e.Name()), i)
		}
	}
}

// visit mémorise la dernière consultation d'un dossier de « Fichiers ».
func visit(dir string) {
	db.Exec("REPLACE INTO folder_seen VALUES(?,?)", dir, time.Now().Unix())
}

// record associe une miniature à son origine et à son dossier source.
func record(name, full string) {
	dir, origin := path.Dir(full), "fichiers"
	if under(full, folderList()) {
		origin = "photos"
	}
	db.Exec("REPLACE INTO thumbs VALUES(?,?,?)", name, origin, dir)
}

func pairs(query string) map[string]string {
	out := map[string]string{}
	rs, err := db.Query(query)
	if err != nil {
		return out
	}
	defer rs.Close()
	for rs.Next() {
		var k, v string
		if rs.Scan(&k, &v) == nil {
			out[k] = v
		}
	}
	return out
}

// used note la dernière utilisation (date du fichier en cache).
func used(p string) {
	now := time.Now()
	os.Chtimes(p, now, now)
}

func drop(p string) {
	os.Remove(p)
	db.Exec("DELETE FROM thumbs WHERE name=?", strings.TrimSuffix(path.Base(p), ".jpg"))
}

func clearThumbs() { // demande explicite : tout, Photos comprises
	eachThumb(func(p string, _ os.FileInfo) { drop(p) })
	badThumb.Clear()
}

// autoPurge ne supprime que des miniatures « Fichiers » ; SQLite et SSD seulement.
func autoPurge() {
	days, _ := strconv.Atoi(setting("thumb_days"))
	if days <= 0 {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	photos := pairs("SELECT thumb,'' FROM photos WHERE thumb<>''")
	// en cas de doute sur la protection des Photos, on ne purge rien
	var n int
	if db.QueryRow("SELECT COUNT(DISTINCT thumb) FROM photos WHERE thumb<>''").Scan(&n) != nil || n != len(photos) {
		return
	}
	dirs, seen, folders := pairs("SELECT name,dir FROM thumbs"), pairs("SELECT dir,seen FROM folder_seen"), folderList()
	eachThumb(func(p string, i os.FileInfo) {
		name := strings.TrimSuffix(path.Base(p), ".jpg")
		dir, known := dirs[name]
		if _, ok := photos[name]; ok || (known && under(dir, folders)) {
			return
		}
		last := i.ModTime()
		if t, err := strconv.ParseInt(seen[dir], 10, 64); known && err == nil {
			last = time.Unix(t, 0)
		}
		if last.Before(cutoff) {
			drop(p)
		}
	})
}

func thumbRoutes(m *http.ServeMux) {
	db.Exec("CREATE TABLE IF NOT EXISTS thumbs(name TEXT PRIMARY KEY, origin TEXT, dir TEXT)")
	db.Exec("CREATE TABLE IF NOT EXISTS folder_seen(dir TEXT PRIMARY KEY, seen INTEGER)")
	go func() {
		for {
			autoPurge()
			time.Sleep(24 * time.Hour)
		}
	}()
	m.HandleFunc("GET /api/v1/thumbs", guard(true, func(w http.ResponseWriter, _ *http.Request) {
		var count, size int64
		eachThumb(func(_ string, i os.FileInfo) { count, size = count+1, size+i.Size() })
		days, _ := strconv.Atoi(setting("thumb_days"))
		reply(w, map[string]any{"count": count, "bytes": size, "quality": setting("thumb_quality"), "days": days})
	}))
	m.HandleFunc("PUT /api/v1/thumbs", guard(true, func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Quality string
			Days    int
		}
		if !body(w, r, &in) {
			return
		}
		if in.Days < 0 || in.Days > 36500 || (in.Quality != "eco" && in.Quality != "normal" && in.Quality != "high") {
			http.Error(w, "réglage invalide", 400)
			return
		}
		db.Exec("REPLACE INTO settings VALUES('thumb_quality',?)", in.Quality)
		db.Exec("REPLACE INTO settings VALUES('thumb_days',?)", strconv.Itoa(in.Days))
		autoPurge()
	}))
	m.HandleFunc("DELETE /api/v1/thumbs", guard(true, func(_ http.ResponseWriter, _ *http.Request) {
		clearThumbs()
	}))
}
