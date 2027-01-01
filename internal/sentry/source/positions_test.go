package source

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func openPositions(t *testing.T, path string) *Positions {
	t.Helper()
	p, err := OpenPositions(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestPositions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "positions.json")
	p := openPositions(t, path)
	if p.Get("a") != "" || p.Damaged() {
		t.Fatal("a missing file must be an empty one")
	}
	p.Set("a", "1")
	p.Set("a", "2")
	if p.Get("a") != "2" {
		t.Fatal("Get must return the last value")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode() != 0o600 {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
	if e, _ := os.ReadDir(filepath.Dir(path)); len(e) != 1 {
		t.Errorf("files left behind: %v", e)
	}
	if got := openPositions(t, path).Get("a"); got != "2" {
		t.Errorf("after reopening: %q", got)
	}
}

func TestPositionsWrittenWithoutClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "positions.json")
	p := openPositions(t, path)
	p.Set("a", "1")
	if _, err := os.Stat(path); err == nil {
		t.Error("Set wrote the file at once")
	}
	waitFor(t, func() bool {
		data, err := os.ReadFile(path)
		return err == nil && strings.Contains(string(data), `"a"`)
	})
}

func TestPositionsDamaged(t *testing.T) {
	big, _ := json.Marshal(map[string]string{"a": strings.Repeat("x", maxPosition+1)})
	many := map[string]string{}
	for i := range maxSources + 1 {
		many[strconv.Itoa(i)] = "1"
	}
	tooMany, _ := json.Marshal(many)
	for name, data := range map[string]string{
		"empty": "", "cut": `{"a":"1`, "list": `["a"]`, "null": "null", "number": `{"a":1}`, "trailing": `{"a":"1"}{"b":"2"}`,
		"long value": string(big), "too many": string(tooMany),
	} {
		path := filepath.Join(t.TempDir(), "positions.json")
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := OpenPositions(path)
		if err == nil || p == nil || !p.Damaged() || p.Get("a") != "" {
			t.Errorf("%s: got %+v, %v; want an error and empty usable positions", name, p, err)
			continue
		}
		p.Set("a", "2")
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		if q := openPositions(t, path); q.Get("a") != "2" || q.Damaged() {
			t.Errorf("%s: not usable afterwards", name)
		}
	}
}

func TestPositionsLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "positions.json")
	p := openPositions(t, path)
	for i := range maxSources + 10 {
		p.Set(strconv.Itoa(i), "1")
	}
	if p.Get(strconv.Itoa(maxSources)) != "" {
		t.Error("more sources than the limit")
	}
	p.Set("0", "2")
	p.Set("1", strings.Repeat("x", maxPosition+1))
	p.Set("2", "\xff")
	if p.Get("0") != "2" || p.Get("1") != "1" || p.Get("2") != "1" {
		t.Error("a known source must still change, and a bad value must not replace a good one")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	openPositions(t, path)
}

// What was saved can be opened again, although JSON needs more room for some
// characters.
func TestPositionsSavedCanBeOpened(t *testing.T) {
	path := filepath.Join(t.TempDir(), "positions.json")
	p := openPositions(t, path)
	for i := range maxSources {
		name := strconv.Itoa(i) + strings.Repeat("\x01", maxPosition-5)
		p.Set(name, "1")
		p.Set(name, strings.Repeat("\x02", maxPosition))
		p.Set(name, "3")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	q, err := OpenPositions(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Size() < maxPositions*9/10 || int64(q.size) < fi.Size() {
		t.Errorf("the file has %d bytes, counted as %d: the limit was not reached", fi.Size(), q.size)
	}
	if got := q.Get("0" + strings.Repeat("\x01", maxPosition-5)); got != "3" {
		t.Errorf("got %q", got)
	}
}

func TestPositionsWriteError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gone")
	p, err := OpenPositions(filepath.Join(dir, "positions.json"))
	if err != nil {
		t.Fatal(err)
	}
	p.Set("a", "1")
	if err := p.Close(); err == nil {
		t.Error("Close must report that nothing was written")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out")
		}
	}
}
