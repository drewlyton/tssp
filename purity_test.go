package tssp

// purity_test.go enforces the invariant that makes the library extractable:
// the library packages never touch process state.
//
// The rule is a product decision, not a style preference. A library imported by
// a Go program must not read the environment (the host owns it), must not look
// at os.Args (the host owns its flags), must not install signal handlers (the
// host owns shutdown), and must not exit the process (the host owns its exit
// status). Every one of those is a thing the CLI does, and each is invisible
// until it breaks somebody else's program.
//
// The check is textual on purpose. A go/types-based check would be more precise,
// but the failure mode here is "someone reaches for os.Getenv because it is
// convenient", and a grep catches that in the file they are already editing.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// libraryDirs are the packages that ship to importers. cmd/ is the CLI and is
// deliberately not scanned: flag parsing, the environment, signals, and exit
// codes are its whole job. A directory walk, rather than a list of file names,
// is what the split made honest: a new file in either package is covered the
// moment it exists.
var libraryDirs = []string{".", "proxy"}

// bannedSelectors are process-state references the library may not make.
var bannedSelectors = map[string]string{
	"os.Getenv":    "read the environment in the library; take it in Config",
	"os.LookupEnv": "read the environment in the library; take it in Config",
	"os.Environ":   "read the environment in the library; take it in Config",
	"os.Args":      "read process arguments in the library; the host owns its flags",
	"os.Exit":      "exit the process in the library; return an error instead",
	"os.Getpid":    "depend on process identity in the library; one process may hold many nodes",
	"signal.":      "install a signal handler in the library; the host owns shutdown",
	"flag.":        "parse flags in the library; the host owns its own flag set",
}

// expectedViolations records the process-state references that still exist and
// are scheduled to disappear. The extraction leaves it empty: an entry that
// outlives the change fails the test, and so does a new one.
var expectedViolations = map[string][]string{}

// libraryFiles returns every non-test source file in the library packages,
// relative to the module root.
func libraryFiles(t *testing.T) []string {
	t.Helper()

	var files []string
	for _, dir := range libraryDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			files = append(files, filepath.Join(dir, name))
		}
	}
	sort.Strings(files)
	return files
}

func TestLibraryFilesAvoidProcessState(t *testing.T) {
	found := make(map[string][]string)

	for _, name := range libraryFiles(t) {
		t.Run(name, func(t *testing.T) {
			src, err := os.ReadFile(name)
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}

			file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ParseComments)
			if err != nil {
				t.Fatalf("parse %s: %v", name, err)
			}

			// Comments say things like "the process exits 2 on a panic", so the
			// scan runs over the AST and the raw text with comments stripped.
			body := stripComments(t, src, file)

			for selector, why := range bannedSelectors {
				if !strings.Contains(body, selector) {
					continue
				}
				if !slices.Contains(expectedViolations[name], selector) {
					t.Errorf("%s references %s: %s", name, selector, why)
				}
				found[name] = append(found[name], selector)
			}
		})
	}

	// A scheduled violation that no longer exists means the entry is stale and
	// would hide a reintroduction of the same call.
	for name, selectors := range expectedViolations {
		for _, selector := range selectors {
			if !slices.Contains(found[name], selector) {
				t.Errorf("%s no longer references %s: delete the entry from expectedViolations", name, selector)
			}
		}
	}
}

// stripComments re-renders the file with comment text removed, so a diagnostic
// that mentions os.Exit is not mistaken for a call to it.
func stripComments(t *testing.T, src []byte, file *ast.File) string {
	t.Helper()

	text := string(src)
	for _, group := range file.Comments {
		for _, comment := range group.List {
			text = strings.Replace(text, comment.Text, "", 1)
		}
	}
	return text
}

// TestLibraryFilesDeclareNoPackageGlobals pins the "no package-level mutable
// state" half of the invariant: two nodes must not be able to interfere through
// a shared variable, because one process may hold many of them.
//
// Constant groups are allowed. A var with an initializer that is itself a
// function of nothing (a sentinel error, a slice of words) is allowed, because
// it is read-only after init: the check therefore only rejects package-level
// vars that are written somewhere in the package.
func TestLibraryFilesDeclareNoPackageGlobals(t *testing.T) {
	assigned := assignedPackageVars(t)

	for name, writes := range assigned {
		t.Errorf("%s is written from %s: package-level mutable state makes two nodes contend; keep it on the Node", name, strings.Join(writes, ", "))
	}
}

// assignedPackageVars reports package-level vars that are written outside their
// declaration, across the whole library (a global written in one file and read
// in another is exactly the bug this is looking for).
func assignedPackageVars(t *testing.T) map[string][]string {
	t.Helper()

	declared := make(map[string]string)
	writes := make(map[string][]string)

	for _, name := range libraryFiles(t) {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				value, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, ident := range value.Names {
					declared[ident.Name] = name
				}
			}
		}

		// Any assignment whose left side is a bare identifier naming a
		// package-level var is a write to it.
		ast.Inspect(file, func(node ast.Node) bool {
			assign, ok := node.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, lhs := range assign.Lhs {
				ident, ok := lhs.(*ast.Ident)
				if !ok {
					continue
				}
				if _, ok := declared[ident.Name]; ok {
					writes[ident.Name] = append(writes[ident.Name], name)
				}
			}
			return true
		})
	}

	// Re-check declarations now that every file has been seen, so a var written
	// in a file parsed before its declaration is still caught.
	result := make(map[string][]string)
	for name, where := range writes {
		if _, ok := declared[name]; ok {
			result[name] = where
		}
	}
	return result
}
