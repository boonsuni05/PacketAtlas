package ui

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"packetatlas/internal/analysis"
)

//go:embed assets/*
var assets embed.FS

func Serve(port int, demos fs.FS) error {
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	addr := listener.Addr().String()
	fmt.Printf("PacketAtlas is running at http://%s/\n", addr)
	server := http.Server{Handler: handler(addr, demos), ReadHeaderTimeout: 5 * time.Second}
	return server.Serve(listener)
}

func handler(addr string, demos fs.FS) http.Handler {
	static, err := fs.Sub(assets, "assets")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServer(http.FS(static)))
	mux.HandleFunc("POST /api/compare", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-PacketAtlas") != "compare" {
			http.Error(w, "Open the local PacketAtlas app to compare captures.", 403)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 128<<20)
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, "Invalid capture upload. Select two captures under 128 MiB combined.", 400)
			return
		}
		defer r.MultipartForm.RemoveAll()
		dir, err := os.MkdirTemp("", "packetatlas-")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		defer os.RemoveAll(dir)
		var names, paths [2]string
		for i, side := range []string{"baseline", "candidate"} {
			paths[i] = filepath.Join(dir, side+".pcap")
			names[i], err = stage(r, demos, side, paths[i])
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		result, err := analysis.Compare(ctx, paths, names)
		if err != nil {
			http.Error(w, err.Error(), 422)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(result)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != addr {
			http.Error(w, "Invalid local host", 403)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func stage(r *http.Request, demos fs.FS, side, path string) (string, error) {
	var src io.ReadCloser
	var name string
	file, header, err := r.FormFile(side)
	switch err {
	case nil:
		src = file
		name = header.Filename
	case http.ErrMissingFile:
		name = r.FormValue(side + "_demo")
		if !fs.ValidPath(name) || filepath.Base(name) != name || filepath.Ext(name) != ".pcap" {
			return "", fmt.Errorf("select a %s capture", side)
		}
		src, err = demos.Open("fixtures/" + name)
		if err != nil {
			return "", fmt.Errorf("unknown %s fixture", side)
		}
	default:
		return "", err
	}
	defer src.Close()
	var magic [4]byte
	_, err = io.ReadFull(src, magic[:])
	switch string(magic[:]) {
	case "\xd4\xc3\xb2\xa1", "\xa1\xb2\xc3\xd4", "\x4d\x3c\xb2\xa1", "\xa1\xb2\x3c\x4d", "\x0a\x0d\x0d\x0a":
	default:
		return "", fmt.Errorf("%s: select a PCAP or PCAPNG capture", side)
	}
	if err != nil {
		return "", err
	}
	out, err := os.Create(path)
	if err != nil {
		return "", err
	}
	if _, err = out.Write(magic[:]); err == nil {
		_, err = io.Copy(out, src)
	}
	closeErr := out.Close()
	if err != nil {
		return "", err
	}
	return name, closeErr
}
