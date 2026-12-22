package pkgv1_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/usareur-af/saltlick/internal/pkgv1"
)

// goatcore publishes the federation package format and its conformance vectors
// (ops/federation/vectors for v1, ops/federation/vectors-v2 for v2). saltlick is
// released separately and reads the same packages with its own code, so this
// test runs every vector package through that code and holds it to the outcome
// the vectors themselves state.
//
// It needs a goatcore checkout and no network: GOATCORE_DIR names the checkout.
// Without it the test is skipped, so a plain `go test ./...` still passes. CI
// sets it to goatcore at the commit in testdata/goatcore.pin.
//
// saltlick stores and serves one party's package at a time; it does not compose
// a pair. So each vector is read as what it is to a directory: one hosted
// package and the key it should verify under. The expectation for each package
// comes from the vector tree, never from a list in this file:
//
//   - a file under malformed/ is refused;
//   - a package whose spec is not one saltlick hosts (pkgv1.HostedSpecs) is
//     refused;
//   - where the vector commits the signing input beside the package, the
//     signature verifies exactly when the package without its signature member
//     is those bytes;
//   - where the tree's README table names a package as failing its signature
//     ("C_SIGNATURE on <party>"), it does not verify;
//   - every other package parses and verifies under the test key of the
//     sovereign_id it declares.
//
// A pair that goatcore refuses to compose for a reason between two packages
// (two versions, an expired term, no shared transport) holds two packages a
// directory accepts; composition is the reader's step, not the directory's.
func TestGoatcoreVectors(t *testing.T) {
	root := os.Getenv("GOATCORE_DIR")
	if root == "" {
		t.Skip("GOATCORE_DIR is not set: goatcore's federation package vectors were not run. " +
			"Set it to a goatcore checkout (CI uses the commit in testdata/goatcore.pin).")
	}
	keys := filepath.Join(root, "ops", "federation", "vectors", "testkeys")
	accepted, refused := 0, 0
	for _, tree := range []string{"vectors", "vectors-v2"} {
		dir := filepath.Join(root, "ops", "federation", tree)
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("%s: %v (is GOATCORE_DIR a goatcore checkout?)", dir, err)
		}
		badSignature := signatureRefusals(t, filepath.Join(dir, "README.md"))

		malformed, _ := filepath.Glob(filepath.Join(dir, "malformed", "*.json"))
		for _, path := range malformed {
			name := tree + "/malformed/" + filepath.Base(path)
			raw := readVector(t, path)
			if p, err := pkgv1.ParseHostedPackage(raw); err == nil {
				t.Errorf("%s: accepted as a package of %s; the vectors refuse it", name, p.SovereignID)
			} else {
				refused++
			}
		}

		packages, _ := filepath.Glob(filepath.Join(dir, "*", "package-*.canonical.json"))
		for _, path := range packages {
			vector := filepath.Base(filepath.Dir(path))
			party := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "package-"), ".canonical.json")
			if strings.Contains(party, ".") {
				continue // package-<party>.signing-input.canonical.json
			}
			name := tree + "/" + vector + "/" + party
			raw := readVector(t, path)

			spec, declared := membersOf(raw)
			want, why := true, ""
			if !slices.Contains(pkgv1.HostedSpecs, spec) {
				want, why = false, "its spec "+spec+" is not one saltlick hosts"
			}
			committed, err := os.ReadFile(strings.TrimSuffix(path, ".canonical.json") + ".signing-input.canonical.json")
			hasInput := err == nil
			if hasInput && !bytes.Equal(withoutSignature(raw), committed) {
				want, why = false, "its bytes are not the signing input the vector commits"
			}
			if badSignature[vector+"/"+party] {
				want, why = false, "the vector's README names it as failing its signature"
			}

			// The key is the one bound to the sovereign_id the package declares,
			// which is not always the name in the file (a pair may hold two
			// packages of one party).
			key, err := pkgv1.DecodeVerifyingKey(strings.TrimSpace(string(readVector(t, filepath.Join(keys, declared+".public.b64")))))
			if err != nil {
				t.Fatalf("%s: test key: %v", name, err)
			}
			p, err := pkgv1.ParseHostedPackage(raw)
			if err == nil {
				err = p.VerifySignature(key)
			}
			switch {
			case want && err != nil:
				t.Errorf("%s: refused (%v); the vectors hold it valid", name, err)
			case !want && err == nil:
				t.Errorf("%s: accepted; the vectors refuse it: %s", name, why)
			case want:
				accepted++
				if hasInput {
					got, err := p.SigningInput()
					if err != nil || !bytes.Equal(got, committed) {
						t.Errorf("%s: signing input differs from the bytes the vector commits (%v)", name, err)
					}
				}
			default:
				refused++
			}
		}
	}
	if accepted == 0 || refused == 0 {
		t.Fatalf("read %d accepted and %d refused vector packages; a goatcore checkout holds both kinds", accepted, refused)
	}
	t.Logf("goatcore vectors: %d packages accepted and %d refused, each as the vectors state", accepted, refused)
}

func readVector(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// membersOf reads the spec and sovereign_id members without this repository's
// parser, so the expectation does not come from the code under test.
func membersOf(raw []byte) (spec, sovereignID string) {
	var doc struct {
		Spec        string `json:"spec"`
		SovereignID string `json:"sovereign_id"`
	}
	_ = json.Unmarshal(raw, &doc)
	return doc.Spec, doc.SovereignID
}

var signatureMember = regexp.MustCompile(`"signature":"[A-Za-z0-9+/=]*",?`)

// withoutSignature removes the top-level signature member from canonical bytes
// as text. Canonical form sorts members, and a base64 value holds no quote, so
// the member is one unbroken run.
func withoutSignature(raw []byte) []byte {
	out := signatureMember.ReplaceAll(raw, nil)
	return bytes.Replace(out, []byte(",}"), []byte("}"), 1)
}

var signatureRow = regexp.MustCompile("^\\|\\s*`([a-z0-9-]+)/`.*`C_SIGNATURE` on ([a-z0-9-]+)")

// signatureRefusals reads a vector tree's README table for the packages it
// names as failing their signature: a row for `<vector>/` whose expected
// outcome is "`C_SIGNATURE` on <party>".
func signatureRefusals(t *testing.T, readme string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	b, err := os.ReadFile(readme)
	if err != nil {
		t.Fatalf("%s: %v", readme, err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if m := signatureRow.FindStringSubmatch(line); m != nil {
			out[m[1]+"/"+m[2]] = true
		}
	}
	return out
}
