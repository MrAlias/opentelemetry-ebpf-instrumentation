// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
)

//go:noinline
func discount(code string, subtotal int64) int64 {
	fmt.Fprintln(os.Stderr, "discount ran")
	if code == "" {
		return subtotal
	}
	return subtotal / 2
}

//go:noinline
func fetch(limit int32, _ bool, strict bool) (string, int32, error) {
	// Grow the stack: Go restarts the function from its entry when it does.
	var stack [64 << 10]byte
	stack[limit&1] = 1
	runtime.KeepAlive(&stack)
	if strict {
		return "", limit, errors.New("strict")
	}
	return "rows", limit, nil
}

type store struct{ base int }

//go:noinline
func (s *store) Add(n int) int { return s.base + n }

//go:noinline
func ratio(f float64, n int) float64 { return f * float64(n) }

func inlined(n int) int { return n + 1 }

func main() {
	s := &store{base: 100}
	fmt.Println("READY")
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		code := strings.TrimSpace(scanner.Text())
		rows, limit, err := fetch(5000, true, code == "STRICT")
		done := make(chan string)
		go func() {
			done <- fmt.Sprintf("RESULT discount=%d fetch=%q,%d,%v add=%d ratio=%v inlined=%d",
				discount(code, 1000), rows, limit, err, s.Add(len(code)), ratio(1.5, 2), inlined(1))
		}()
		fmt.Println(<-done)
	}
}
