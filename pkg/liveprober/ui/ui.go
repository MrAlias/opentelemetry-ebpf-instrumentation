// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package ui serves the web interface for dynamic instrumentation.
package ui // import "go.opentelemetry.io/obi/pkg/liveprober/ui"

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed static
var files embed.FS

// Handler serves a page that finds its OBI instances at /v1/dynamic-instrumentation/instances.
func Handler() http.Handler {
	static, err := fs.Sub(files, "static")
	if err != nil {
		panic(err) // only an invalid path literal fails
	}
	server := http.FileServerFS(static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		// Captured values come from the observed application, so nothing inline may run.
		header.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("Cache-Control", "no-cache")
		server.ServeHTTP(w, r)
	})
}
