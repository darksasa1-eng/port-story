package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"-version"}, &out, &out); err != nil || !strings.Contains(out.String(), "0.1.0") {
		t.Fatal(err)
	}
	for _, args := range [][]string{{}, {"0"}, {"65536"}, {"-1"}, {"hello"}, {"80", "81"}, {"-watch=-1s", "80"}, {"-unknown"}} {
		out.Reset()
		if run(args, &out, &out) == nil {
			t.Fatal("accepted", args)
		}
	}
	if err := run([]string{"-h"}, &out, &out); err != nil {
		t.Fatal(err)
	}
}
