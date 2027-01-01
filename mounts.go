package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"
)

type mount struct {
	name, dir string
	root      *os.Root
}

var mounts []*mount

func openMounts() {
	spec := os.Getenv("DATA_MOUNTS")
	if spec == "" {
		spec = ":" + env("DATA_DIR", "/data")
	}
	for _, item := range strings.Split(spec, ",") {
		name, dir, ok := strings.Cut(strings.TrimSpace(item), ":")
		bad := !ok || strings.Contains(name, "/") || name == "." || name == ".." || mountByName(name) != nil
		if bad || (name == "" && os.Getenv("DATA_MOUNTS") != "") {
			log.Fatal("DATA_MOUNTS invalide : ", item)
		}
		for _, m := range mounts { // des disques imbriqués permettraient des copies sans fin
			x, y := path.Clean(m.dir)+"/", path.Clean(dir)+"/"
			if strings.HasPrefix(x, y) || strings.HasPrefix(y, x) {
				log.Fatal("DATA_MOUNTS : chemins imbriqués : ", item)
			}
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			log.Fatal(err)
		}
		mounts = append(mounts, &mount{name, dir, root})
	}
}

func mountByName(n string) *mount {
	for _, m := range mounts {
		if m.name == n {
			return m
		}
	}
	return nil
}

func clean(q string) string {
	if p := strings.TrimPrefix(path.Clean("/"+q), "/"); p != "" {
		return p
	}
	return "."
}

// split découpe « disque/chemin » ; sans DATA_MOUNTS, tout est dans l'unique racine.
func split(full string) (*mount, string, bool) {
	p := clean(full)
	if len(mounts) == 1 && mounts[0].name == "" {
		return mounts[0], p, true
	}
	name, rest, _ := strings.Cut(p, "/")
	m := mountByName(name)
	if m == nil || name == "" {
		return nil, ".", false
	}
	return m, clean(rest), true
}

func listMounts(w http.ResponseWriter) {
	out := []entry{}
	for _, m := range mounts {
		if i, err := m.root.Stat("."); err == nil {
			out = append(out, entry{Name: m.name, Dir: true, Time: i.ModTime().Unix(), Mount: true})
		}
	}
	reply(w, out)
}

func stats(w http.ResponseWriter, _ *http.Request) {
	var user string
	db.QueryRow("SELECT user FROM admin").Scan(&user)
	var total, used uint64
	seen := map[syscall.Fsid]bool{} // un même disque n'est compté qu'une fois
	list := []map[string]any{}
	for _, m := range mounts {
		var st syscall.Statfs_t
		if syscall.Statfs(m.dir, &st) != nil {
			continue
		}
		t, u := st.Blocks*uint64(st.Bsize), (st.Blocks-st.Bfree)*uint64(st.Bsize)
		list = append(list, map[string]any{"name": m.name, "total": t, "used": u})
		if !seen[st.Fsid] {
			seen[st.Fsid], total, used = true, total+t, used+u
		}
	}
	reply(w, map[string]any{"user": user, "total": total, "used": used, "mounts": list})
}

// copyTree copie sous un nom temporaire, vérifie et publie sans écraser. Si move,
// supprime ensuite uniquement ce qui a été copié. En cas d'échec, la source reste.
func copyTree(ctx context.Context, src *os.Root, p string, dst *os.Root, to string, move bool, publish func(*os.Root, string, string) error) error {
	tmp := path.Join(path.Dir(to), ".part-"+rnd(9))
	var done []string
	err := fs.WalkDir(src.FS(), p, func(n string, d fs.DirEntry, err error) error {
		if err = errors.Join(err, ctx.Err()); err != nil {
			return err
		}
		target := tmp + strings.TrimPrefix(n, p)
		done = append(done, n)
		if d.IsDir() {
			return dst.Mkdir(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return errors.New("lien ou fichier spécial")
		}
		in, err := src.Open(n)
		if err != nil {
			return err
		}
		defer in.Close()
		i, err := in.Stat()
		if err != nil {
			return err
		}
		out, err := dst.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, i.Mode().Perm())
		if err != nil {
			return err
		}
		c, err := copyVerified(ctx, in, out, dst, target)
		if err != nil {
			return err
		}
		if j, e := src.Stat(n); e != nil || c != j.Size() || !j.ModTime().Equal(i.ModTime()) {
			return errors.New("source modifiée pendant la copie")
		}
		return dst.Chtimes(target, i.ModTime(), i.ModTime())
	})
	if err == nil {
		if err = ctx.Err(); err == nil {
			err = publish(dst, tmp, to)
		}
	}
	if err != nil {
		dst.RemoveAll(tmp)
		return err
	}
	if !move {
		return nil
	}
	syscall.Sync() // tout est sur disque avant de toucher à la source
	for i := len(done) - 1; i >= 0; i-- {
		err = errors.Join(err, src.Remove(done[i]))
	}
	return err
}

var searchMu sync.Mutex // une recherche à la fois pour ménager les HDD

func search(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if len(q) < 2 {
		http.Error(w, "2 caractères minimum", 400)
		return
	}
	if !searchMu.TryLock() {
		http.Error(w, "recherche déjà en cours", 429)
		return
	}
	defer searchMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	out := []entry{}
	for _, m := range mounts {
		fs.WalkDir(m.root.FS(), ".", func(n string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil || len(out) >= 200 {
				return fs.SkipAll
			}
			if err != nil || n == "." {
				return nil
			}
			if d.Name() == trash {
				return fs.SkipDir
			}
			if !strings.HasPrefix(d.Name(), ".part-") && strings.Contains(strings.ToLower(d.Name()), q) {
				if i, e := d.Info(); e == nil && (d.IsDir() || d.Type().IsRegular()) {
					out = append(out, entry{Name: path.Join(m.name, n), Dir: d.IsDir(), Size: i.Size(), Time: i.ModTime().Unix()})
				}
			}
			return nil
		})
	}
	if ctx.Err() != nil || len(out) >= 200 {
		w.Header().Set("X-Partial", "1")
	}
	reply(w, out)
}
