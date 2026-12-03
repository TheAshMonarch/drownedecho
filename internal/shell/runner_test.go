package shell

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestCappedWriter(t *testing.T) {
	var dst bytes.Buffer
	w := &cappedWriter{w: &dst}
	payload := strings.Repeat("x", streamLimit+10)
	n, err := io.WriteString(w, payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write() = %d, %v", n, err)
	}
	if !strings.Contains(dst.String(), "[output truncated]") {
		t.Fatal("missing truncation marker")
	}
	if len(dst.String()) > streamLimit+64 {
		t.Fatalf("output exceeded cap plus marker: %d", dst.Len())
	}
}

func TestLineReader(t *testing.T) {
	r := newLineReader(strings.NewReader("pwd\r\ncat /x\n"))
	for _, want := range []string{"pwd", "cat /x"} {
		got, err := r.ReadLine()
		if err != nil || got != want {
			t.Fatalf("ReadLine() = %q, %v; want %q", got, err, want)
		}
	}
}
