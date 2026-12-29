// A fixture app for the Go SDK's coverage mode test (coverage_test.go): built with -cover -covermode=atomic, it
// serves a few routes through the SDK's middleware in replay mode until its stdin closes.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/coverage"
	"time"

	fidiba "github.com/fidiba-dev/fidiba-go"
)

func cartHandler(w http.ResponseWriter, r *http.Request) {
	n := 1
	if r.URL.RawQuery == "pair" {
		n = 2
	}
	json.NewEncoder(w).Encode(map[string]any{"cart": cart(n), "label": label(n)})
}

func checkoutHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, checkout())
}

func slowHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, slow(), (&box[int]{v: 3}).get())
}

// childHandler runs this program again as a child: code the SDK cannot see.
func childHandler(w http.ResponseWriter, r *http.Request) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "COVAPP_CHILD=1", "FIDIBA_MODE=off")
	fmt.Fprint(w, cmd.Run() == nil)
}

func dump(dir string) {
	double(1)
	var meta, ctrs bytes.Buffer
	if err := coverage.WriteMeta(&meta); err != nil {
		panic(err)
	}
	if err := coverage.WriteCounters(&ctrs); err != nil {
		panic(err)
	}
	os.WriteFile(filepath.Join(dir, "meta"), meta.Bytes(), 0o600)
	os.WriteFile(filepath.Join(dir, "counters"), ctrs.Bytes(), 0o600)
}

func main() {
	if os.Getenv("COVAPP_CHILD") == "1" {
		fmt.Println(double(2))
		return
	}
	if dir := os.Getenv("COVAPP_DUMP"); dir != "" {
		dump(dir) // the decoder's test data
		return
	}
	sdk, err := fidiba.Init(fidiba.Options{})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/cart", cartHandler)
	mux.HandleFunc("/checkout", checkoutHandler)
	mux.HandleFunc("/slow", slowHandler)
	mux.HandleFunc("/child", childHandler)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv := &http.Server{Handler: fidiba.Middleware(mux)}
	go srv.Serve(ln)
	fmt.Println(ln.Addr().String())
	io.Copy(io.Discard, os.Stdin) // a clean exit when the test closes stdin
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	sdk.Shutdown(ctx)
}
