package kmipkit

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docPages are the pages whose blocks of Go must compile. Each block is
// declarations (functions, types) of one package; they are compiled
// together, with the imports below, against this package.
var docPages = []string{
	filepath.Join("..", "..", "docs", "go.md"),
	"README.md",
}

const docHeader = `package docs

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"
)

var (
	_ = context.Background
	_ = errors.New
	_ = fmt.Println
	_ = log.Print
	_ = os.Exit
	_ sync.Mutex
	_ = time.Now
	_ = kmipkit.Connect
)
`

// TestDocumentationCompiles builds the blocks of Go of docPages with go vet.
func TestDocumentationCompiles(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a module: not in -short")
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go command is not in PATH")
	}
	binding, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile("(?s)```go\n(.*?)```")
	var source strings.Builder
	source.WriteString(docHeader)
	blocks := 0
	for _, page := range docPages {
		text, err := readText(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range block.FindAllStringSubmatch(string(text), -1) {
			source.WriteString("\n// " + filepath.Base(page) + "\n" + match[1])
			blocks++
		}
	}
	if blocks == 0 {
		t.Fatal("no block of Go found")
	}
	dir := t.TempDir()
	module := "module docs\n\ngo 1.24\n\nrequire github.com/NeverWe1come/KMIPKit-Final/bindings/go v0.0.0\n\n" +
		"replace github.com/NeverWe1come/KMIPKit-Final/bindings/go => " + filepath.ToSlash(binding) + "\n"
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", module)
	write("docs.go", source.String())
	vet := exec.Command(goTool, "vet", ".")
	vet.Dir = dir
	// The flags of the go command that runs the tests (a build tag such as
	// kmipkit_manual, on Windows) hold for the documentation too.
	vet.Env = append(os.Environ(), "GOFLAGS="+strings.TrimSpace(os.Getenv("GOFLAGS")+" -mod=mod"))
	if out, err := vet.CombinedOutput(); err != nil {
		t.Fatalf("the documentation's Go does not build (%d blocks):\n%s", blocks, out)
	}
}
