package main

import (
	"archive/zip"
	"errors"
	"html"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

var allowed = regexp.MustCompile(`</?(?:b|u|ol|li|p)>|<br>|<(?:p|li) class="[slt]">`)
var rich = regexp.MustCompile(`^<(p|ol)\b`)
var mirrorMu sync.Mutex

// sanitize : seules les balises exactes ci-dessus passent, tout le reste est échappé.
func sanitize(s string) string {
	var out strings.Builder
	text := func(t string) { out.WriteString(html.EscapeString(html.UnescapeString(t))) }
	last := 0
	for _, i := range allowed.FindAllStringIndex(s, -1) {
		text(s[last:i[0]])
		out.WriteString(s[i[0]:i[1]])
		last = i[1]
	}
	text(s[last:])
	return out.String()
}

// render convertit le HTML assaini en Markdown (md) ou en texte brut.
func render(body string, md bool) string {
	if !rich.MatchString(body) {
		return body // ancienne note en texte simple
	}
	var out strings.Builder
	var num []int
	var closing []string
	last := 0
	for _, i := range allowed.FindAllStringIndex(body, -1) {
		out.WriteString(html.UnescapeString(body[last:i[0]]))
		tag := body[i[0]:i[1]]
		last = i[1]
		switch {
		case tag == "<ol>":
			num = append(num, 0)
		case tag == "</ol>" && len(num) > 0:
			num = num[:len(num)-1]
		case strings.HasPrefix(tag, "<li") || strings.HasPrefix(tag, "<p"):
			end := ""
			if tag[1] == 'l' && len(num) > 0 {
				num[len(num)-1]++
				out.WriteString(strings.Repeat("   ", len(num)-1) + strconv.Itoa(num[len(num)-1]) + ". ")
			}
			if md && strings.Contains(tag, `"t"`) {
				out.WriteString("# ")
			} else if md && strings.Contains(tag, `"l"`) {
				out.WriteString("## ")
			} else if md && strings.Contains(tag, `"s"`) {
				out.WriteString("<small>")
				end = "</small>"
			}
			closing = append(closing, end)
		case tag == "</p>" || tag == "</li>":
			if n := len(closing); n > 0 {
				out.WriteString(closing[n-1])
				closing = closing[:n-1]
			}
			out.WriteString("\n")
		case tag == "<br>":
			if !strings.HasPrefix(body[last:], "</") {
				out.WriteString("\n")
			}
		case md && (tag == "<b>" || tag == "</b>"):
			out.WriteString("**")
		case md:
			out.WriteString(tag) // <u> : pas d'équivalent Markdown
		}
	}
	out.WriteString(html.UnescapeString(body[last:]))
	return out.String()
}

func fileName(title string, id int64, ext string) string {
	r := []rune(strings.Map(func(c rune) rune {
		if unicode.IsLetter(c) || unicode.IsDigit(c) {
			return c
		}
		return '-'
	}, title))
	if len(r) > 60 {
		r = r[:60]
	}
	return string(r) + "-" + strconv.FormatInt(id, 10) + ext
}

func setting(k string) (v string) {
	db.QueryRow("SELECT v FROM settings WHERE k=?", k).Scan(&v)
	return
}

// mirror écrit la note en .md (ou la met à la corbeille). Un fichier modifié
// hors de Nasbox n'est jamais écrasé : il est mis de côté.
func mirror(id int64, remove bool) error {
	folder := setting("notes_dir")
	if folder == "" {
		return nil
	}
	m, dir, ok := split(folder)
	if !ok {
		return fs.ErrNotExist
	}
	mirrorMu.Lock()
	defer mirrorMu.Unlock()
	var title, body, tags, name, hash string
	if err := db.QueryRow("SELECT title,body,tags,file,hash FROM notes WHERE id=?", id).Scan(&title, &body, &tags, &name, &hash); err != nil {
		return err
	}
	if name == "" {
		name = fileName(title, id, ".md")
	}
	p := path.Join(dir, name)
	old, err := m.root.ReadFile(p)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err == nil && sha(string(old)) != hash {
		if err = commit(m.root, p, p+".conflit-"+time.Now().Format("20060102-150405")+".md", false); err != nil {
			return err
		}
	} else if err == nil && remove {
		dropShares(m.name, p)
		m.root.Mkdir(trash, 0o755)
		_, err = toTrash(m.root, p)
		return err
	}
	if remove {
		return nil
	}
	text := "# " + title + "\n\n" + render(body, true)
	if tags != "" {
		text += "\n\nTags : " + tags
	}
	part := path.Join(dir, ".part-"+rnd(9))
	defer m.root.Remove(part)
	if err = m.root.WriteFile(part, []byte(text), 0o644); err != nil {
		return err
	}
	if err = commit(m.root, part, p, true); err != nil {
		return err
	}
	_, err = db.Exec("UPDATE notes SET file=?,hash=? WHERE id=?", name, sha(text), id)
	return err
}

func noteIDs() (ids []int64) {
	rs, err := db.Query("SELECT id FROM notes")
	if err != nil {
		return
	}
	defer rs.Close()
	for rs.Next() {
		var id int64
		if rs.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	return
}

func plain(id int64) (name, text string, err error) {
	var title, body string
	err = db.QueryRow("SELECT title,body FROM notes WHERE id=?", id).Scan(&title, &body)
	return fileName(title, id, ".txt"), title + "\n\n" + render(body, false), err
}

func noteRoutes(m *http.ServeMux) {
	db.Exec("CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT)")
	db.Exec("ALTER TABLE notes ADD COLUMN file TEXT NOT NULL DEFAULT ''")
	db.Exec("ALTER TABLE notes ADD COLUMN hash TEXT NOT NULL DEFAULT ''")
	warn := func(w http.ResponseWriter, err error) {
		msg := ""
		if err != nil {
			msg = "Enregistré dans Nasbox, mais le fichier .md n’a pas pu être mis à jour."
		}
		reply(w, map[string]string{"warning": msg})
	}
	save := func(w http.ResponseWriter, r *http.Request) {
		var n struct {
			Title, Body, Color, Tags string
			Pinned                   bool
		}
		if !body(w, r, &n) { // 64 Kio max
			return
		}
		q := "INSERT INTO notes(title,body,pinned,color,tags,updated) VALUES(?,?,?,?,?,?)"
		args := []any{n.Title, sanitize(n.Body), n.Pinned, n.Color, n.Tags, time.Now().Unix()}
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if id != 0 {
			q = "UPDATE notes SET title=?,body=?,pinned=?,color=?,tags=?,updated=? WHERE id=?"
			args = append(args, id)
		}
		res, err := db.Exec(q, args...)
		if err != nil {
			fail(w, err)
			return
		}
		if id == 0 {
			id, _ = res.LastInsertId()
		}
		warn(w, mirror(id, false))
	}
	m.HandleFunc("GET /api/v1/notes", guard(false, func(w http.ResponseWriter, _ *http.Request) {
		rows(w, "SELECT id,title,body,pinned,color,tags FROM notes ORDER BY pinned DESC,updated DESC", "id", "title", "body", "pinned", "color", "tags")
	}))
	m.HandleFunc("POST /api/v1/notes", guard(false, save))
	m.HandleFunc("PUT /api/v1/notes/{id}", guard(false, save))
	m.HandleFunc("DELETE /api/v1/notes/{id}", guard(false, func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if setting("notes_dir") == "" { // sans dossier miroir : copie de secours sur /config
			name, text, err := plain(id)
			bin := path.Join(env("CONFIG_DIR", "/config"), "corbeille")
			if err == nil {
				os.MkdirAll(bin, 0o700)
				err = os.WriteFile(path.Join(bin, rnd(4)+"-"+name), []byte(text), 0o600)
			}
			if err != nil {
				fail(w, err)
				return
			}
		}
		if err := mirror(id, true); err != nil {
			fail(w, err) // on garde la note si son fichier ne peut pas être traité
			return
		}
		db.Exec("DELETE FROM notes WHERE id=?", id)
	}))
	var dupMu sync.Mutex
	m.HandleFunc("POST /api/v1/notes/{id}/duplicate", guard(false, func(w http.ResponseWriter, r *http.Request) {
		dupMu.Lock()
		defer dupMu.Unlock()
		var title string
		if err := db.QueryRow("SELECT title FROM notes WHERE id=?", r.PathValue("id")).Scan(&title); err != nil {
			http.Error(w, "introuvable", 404)
			return
		}
		name := ""
		for i, used := 1, 1; used > 0; i++ {
			name = title + " (" + strconv.Itoa(i) + ")"
			if err := db.QueryRow("SELECT COUNT(*) FROM notes WHERE title=?", name).Scan(&used); err != nil {
				fail(w, err)
				return
			}
		}
		res, err := db.Exec("INSERT INTO notes(title,body,pinned,color,tags,updated) SELECT ?,body,pinned,color,tags,? FROM notes WHERE id=?", name, time.Now().Unix(), r.PathValue("id"))
		if err != nil {
			fail(w, err)
			return
		}
		id, _ := res.LastInsertId()
		warn(w, mirror(id, false))
	}))
	// Prépare le .md à partager ; chemin vide si aucun dossier miroir.
	m.HandleFunc("POST /api/v1/notes/{id}/file", guard(false, func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		p, folder := "", setting("notes_dir")
		if folder != "" {
			if err := mirror(id, false); err != nil {
				fail(w, err)
				return
			}
			var name string
			db.QueryRow("SELECT file FROM notes WHERE id=?", id).Scan(&name)
			p = path.Join(folder, name)
		}
		reply(w, map[string]string{"path": p})
	}))
	m.HandleFunc("GET /api/v1/notes/folder", guard(false, func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]string{"path": setting("notes_dir")})
	}))
	// Fichiers miroirs (et conflits) du dossier actuel.
	m.HandleFunc("GET /api/v1/notes/files", guard(true, func(w http.ResponseWriter, _ *http.Request) {
		reply(w, mirrorFiles())
	}))
	m.HandleFunc("PUT /api/v1/notes/folder", guard(true, func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Path, Mode string }
		if !body(w, r, &in) {
			return
		}
		p := ""
		if in.Path != "" {
			p = clean(in.Path)
			mnt, rel, ok := split(p)
			if ok {
				i, err := mnt.root.Stat(rel)
				ok = err == nil && i.IsDir() && !strings.Contains("/"+rel+"/", "/"+trash+"/")
			}
			if !ok {
				http.Error(w, "dossier introuvable", 400)
				return
			}
		}
		if p == setting("notes_dir") || (in.Mode != "move" && in.Mode != "delete" && in.Mode != "keep") {
			http.Error(w, "même dossier ou choix invalide", 400)
			return
		}
		if in.Mode == "delete" {
			if r.Header.Get("X-Confirm") != "delete" {
				http.Error(w, "confirmation explicite requise", 428)
				return
			}
			if err := deleteAllNotes(); err != nil {
				fail(w, err) // le dossier actif reste inchangé
				return
			}
		}
		if _, err := db.Exec("REPLACE INTO settings VALUES('notes_dir',?)", p); err != nil {
			fail(w, err)
			return
		}
		if in.Mode != "move" {
			db.Exec("UPDATE notes SET file='',hash=''")
			warn(w, nil)
			return
		}
		var err error
		for _, id := range noteIDs() {
			avoidClash(id, p)
			err = errors.Join(err, mirror(id, false))
		}
		warn(w, err)
	}))
	download := func(w http.ResponseWriter, kind, name string) {
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	}
	m.HandleFunc("GET /api/v1/notes/{id}/txt", guard(false, func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		name, text, err := plain(id)
		if err != nil {
			http.Error(w, "introuvable", 404)
			return
		}
		download(w, "text/plain; charset=utf-8", name)
		io.WriteString(w, text)
	}))
	m.HandleFunc("GET /api/v1/notes/export", guard(false, func(w http.ResponseWriter, _ *http.Request) {
		download(w, "application/zip", "notes-"+time.Now().Format(time.DateOnly)+".zip")
		z := zip.NewWriter(w)
		defer z.Close()
		for _, id := range noteIDs() {
			if name, text, err := plain(id); err == nil {
				if f, err := z.Create(name); err == nil {
					io.WriteString(f, text)
				}
			}
		}
	}))
}

func mirrorFiles() []string {
	out := []string{}
	folder := setting("notes_dir")
	m, dir, ok := split(folder)
	if folder == "" || !ok {
		return out
	}
	f, err := m.root.Open(dir)
	if err != nil {
		return out
	}
	defer f.Close()
	items, _ := f.ReadDir(-1)
	for name := range pairs("SELECT file,'' FROM notes WHERE file<>''") {
		for _, e := range items {
			if e.Type().IsRegular() && (e.Name() == name || strings.HasPrefix(e.Name(), name+".conflit-")) {
				out = append(out, path.Join(folder, e.Name()))
			}
		}
	}
	return out
}

// avoidClash : un fichier différent déjà présent n'est pas touché, la note change de nom.
func avoidClash(id int64, folder string) {
	m, dir, ok := split(folder)
	var title, name, hash string
	if !ok || db.QueryRow("SELECT title,file,hash FROM notes WHERE id=?", id).Scan(&title, &name, &hash) != nil {
		return
	}
	if name == "" {
		name = fileName(title, id, ".md")
	}
	if old, err := m.root.ReadFile(path.Join(dir, name)); err == nil && sha(string(old)) != hash {
		db.Exec("UPDATE notes SET file=?,hash='' WHERE id=?", fileName(title, id, "-"+rnd(4)+".md"), id)
	}
}

// deleteAllNotes : copie de secours sur /config, miroirs vers .corbeille, puis SQLite.
func deleteAllNotes() error {
	bin := path.Join(env("CONFIG_DIR", "/config"), "corbeille")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		return err
	}
	files := mirrorFiles()
	for _, id := range noteIDs() {
		name, text, err := plain(id)
		if err == nil {
			err = os.WriteFile(path.Join(bin, rnd(4)+"-"+name), []byte(text), 0o600)
		}
		if err == nil {
			err = mirror(id, true)
		}
		if err != nil {
			return err
		}
		db.Exec("DELETE FROM notes WHERE id=?", id)
	}
	for _, full := range files { // conflits et fichiers modifiés hors de Nasbox
		if m, rel, ok := split(full); ok {
			if _, err := m.root.Lstat(rel); err == nil {
				if _, err = toTrash(m.root, rel); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
