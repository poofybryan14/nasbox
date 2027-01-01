package main

import (
	"context"
	"encoding/json"
	"fmt"
	"image"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"os/exec"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rwcarlsen/goexif/exif"
)

var videoExt = regexp.MustCompile(`(?i)\.(mp4|webm|mov|m4v|mkv)$`)

// ff lance ffmpeg/ffprobe sur un fichier ouvert via os.Root (descripteur 3) :
// aucun chemin transmis, pas de réseau, conteneurs MP4/MOV/WebM uniquement.
func ff(root *os.Root, n, bin string, before, after []string) ([]byte, error) {
	f, err := root.Open(n)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	args := append([]string{"-v", "error", "-protocol_whitelist", "file,pipe", "-format_whitelist", "mov,matroska"}, before...)
	cmd := exec.CommandContext(ctx, bin, append(args, after...)...)
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = []string{}
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if e, ok := err.(*exec.ExitError); ok {
		log.Printf("%s %q : %v : %s", bin, n, err, e.Stderr)
	} else if err != nil {
		log.Printf("%s %q : %v", bin, n, err)
	}
	return out, err
}

type probeInfo struct {
	Format struct {
		Duration string `json:"duration"`
		BitRate  string `json:"bit_rate"`
	} `json:"format"`
	Streams []struct {
		Type   string `json:"codec_type"`
		Codec  string `json:"codec_name"`
		Width  int    `json:"width"`
		Height int    `json:"height"`
		FPS    string `json:"avg_frame_rate"`
		Side   []struct {
			Rotation float64 `json:"rotation"`
		} `json:"side_data_list"`
	} `json:"streams"`
}

func probe(root *os.Root, n string) (p probeInfo, err error) {
	out, err := ff(root, n, "ffprobe", nil, []string{"-show_format", "-show_streams", "-of", "json", "/proc/self/fd/3"})
	if err == nil {
		err = json.Unmarshal(out, &p)
	}
	return
}

// videoThumb extrait une seule image ; "" en cas d'échec (icône ▶).
func videoThumb(root *os.Root, n, name string) string {
	p, err := probe(root, n)
	if err != nil {
		return ""
	}
	dur, _ := strconv.ParseFloat(p.Format.Duration, 64)
	px, _, q := preset()
	scale := fmt.Sprintf("scale=%.0f:%.0f:force_original_aspect_ratio=decrease,format=yuvj420p", px, px)
	for _, at := range []float64{min(1, max(0, dur*0.1)), 0} { // second essai au début
		out, err := ff(root, n, "ffmpeg", []string{"-nostdin", "-threads", "1", "-ss", strconv.FormatFloat(at, 'f', 2, 64)},
			[]string{"-i", "/proc/self/fd/3", "-frames:v", "1", "-vf", scale, "-q:v", q, "-c:v", "mjpeg", "-f", "image2pipe", "pipe:1"})
		if err == nil && len(out) > 0 {
			if err = os.WriteFile(thumbPath(name), out, 0o600); err == nil {
				return name
			}
			log.Print("miniature : ", err)
		}
	}
	return ""
}

var (
	metaMu    sync.Mutex // une extraction à la fois
	metaCache = map[string][][2]string{}
)

func fileMeta(w http.ResponseWriter, _ *http.Request, a *access, p string) {
	i, err := a.root.Stat(p)
	if err != nil || !i.Mode().IsRegular() {
		http.Error(w, "introuvable", 404)
		return
	}
	full := path.Join(a.mount, p)
	key := fmt.Sprintf("%s|%d|%d", full, i.Size(), i.ModTime().UnixNano())
	metaMu.Lock()
	defer metaMu.Unlock()
	if m, ok := metaCache[key]; ok {
		reply(w, m)
		return
	}
	var out [][2]string
	add := func(k, v string) {
		if v != "" {
			out = append(out, [2]string{k, v})
		}
	}
	add("Nom", path.Base(p))
	add("Disque / chemin", full)
	add("Taille", fmt.Sprintf("%.2f Mo", float64(i.Size())/1048576))
	add("Type", mime.TypeByExtension(strings.ToLower(path.Ext(p))))
	add("Modifié le", i.ModTime().Format("02/01/2006 15:04"))
	if videoExt.MatchString(p) {
		videoMeta(a.root, p, add)
	} else {
		imageMeta(a.root, p, add)
	}
	if len(metaCache) >= 500 {
		clear(metaCache)
	}
	metaCache[key] = out
	reply(w, out)
}

func videoMeta(root *os.Root, n string, add func(k, v string)) {
	p, err := probe(root, n)
	if err != nil {
		return
	}
	if d, err := strconv.ParseFloat(p.Format.Duration, 64); err == nil {
		add("Durée", (time.Duration(d) * time.Second).String())
	}
	if b, err := strconv.ParseFloat(p.Format.BitRate, 64); err == nil {
		add("Débit", fmt.Sprintf("%.1f Mbit/s", b/1e6))
	}
	for _, s := range p.Streams {
		switch s.Type {
		case "video":
			w, h := s.Width, s.Height
			for _, side := range s.Side {
				if int(side.Rotation)%180 != 0 {
					w, h = h, w
				}
			}
			add("Résolution", fmt.Sprintf("%d × %d", w, h))
			add("Codec vidéo", s.Codec)
			x, y, _ := strings.Cut(s.FPS, "/")
			num, _ := strconv.ParseFloat(x, 64)
			den, _ := strconv.ParseFloat(y, 64)
			if den > 0 && num > 0 {
				add("Images/s", fmt.Sprintf("%.2f", num/den))
			}
		case "audio":
			add("Codec audio", s.Codec)
		}
	}
}

func imageMeta(root *os.Root, n string, add func(k, v string)) {
	defer func() { recover() }() // EXIF corrompu
	f, err := root.Open(n)
	if err != nil {
		return
	}
	defer f.Close()
	cfg, _, cfgErr := image.DecodeConfig(f)
	f.Seek(0, io.SeekStart)
	x, err := exif.Decode(f)
	w, h := cfg.Width, cfg.Height
	if err == nil {
		if t, e := x.Get(exif.Orientation); e == nil {
			if o, e := t.Int(0); e == nil && o >= 5 {
				w, h = h, w
			}
		}
	}
	if cfgErr == nil {
		add("Dimensions", fmt.Sprintf("%d × %d", w, h))
	}
	if err != nil {
		return
	}
	if t, e := x.DateTime(); e == nil {
		add("Prise de vue", t.Format("02/01/2006 15:04"))
	}
	text := func(label string, field exif.FieldName) {
		if t, e := x.Get(field); e == nil {
			if s, e := t.StringVal(); e == nil {
				add(label, strings.TrimSpace(s))
			}
		}
	}
	text("Marque", exif.Make)
	text("Appareil", exif.Model)
	text("Objectif", exif.LensModel)
	if t, e := x.Get(exif.ISOSpeedRatings); e == nil {
		if v, e := t.Int(0); e == nil {
			add("ISO", strconv.Itoa(v))
		}
	}
	ratio := func(label string, field exif.FieldName, show func(a, b int64) string) {
		if t, e := x.Get(field); e == nil {
			if a, b, e := t.Rat2(0); e == nil && a > 0 && b > 0 {
				add(label, show(a, b))
			}
		}
	}
	ratio("Ouverture", exif.FNumber, func(a, b int64) string { return fmt.Sprintf("f/%.1f", float64(a)/float64(b)) })
	ratio("Exposition", exif.ExposureTime, func(a, b int64) string {
		if a < b {
			return fmt.Sprintf("1/%.0f s", float64(b)/float64(a))
		}
		return fmt.Sprintf("%.1f s", float64(a)/float64(b))
	})
	ratio("Focale", exif.FocalLength, func(a, b int64) string { return fmt.Sprintf("%.1f mm", float64(a)/float64(b)) })
	if lat, lon, e := x.LatLong(); e == nil {
		add("GPS", fmt.Sprintf("%.6f, %.6f", lat, lon))
	}
}
