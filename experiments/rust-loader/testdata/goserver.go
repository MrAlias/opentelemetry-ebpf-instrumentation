// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func client(base string) {
	do := func(m, p, tp string) {
		req, _ := http.NewRequest(m, base+p, strings.NewReader(""))
		if tp != "" {
			req.Header.Set("traceparent", tp)
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Println("client error", err)
			return
		}
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}
	do("GET", "/ok", "")
	do("GET", "/ok?q=1", "")
	do("POST", "/items/42", "")
	do("GET", "/fail", "")
	do("GET", "/slow", "")
	do("GET", "/missing", "")
	do("DELETE", "/items/7", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	fmt.Println("client done")
}

func main() {
	if len(os.Args) > 1 {
		client(os.Args[1])
		return
	}
	http.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello") })
	http.HandleFunc("/items/", func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); w.WriteHeader(201) })
	http.HandleFunc("/fail", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) })
	http.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) { time.Sleep(50 * time.Millisecond) })
	panic(http.ListenAndServe("127.0.0.1:18080", nil))
}
