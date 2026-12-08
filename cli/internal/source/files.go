// Package source loads the resources the scanner inspects, either from
// manifest files or from a live cluster.
package source

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"

	"pqc-on-k8s.dev/cli/internal/check"
)

// Files holds resources loaded from manifests and can serve the Secrets
// among them to the scanner.
type Files struct {
	Objects []*unstructured.Unstructured
	secrets map[string]*unstructured.Unstructured
}

// LoadFiles reads YAML or JSON manifests from the given paths. A path may be
// a file, a directory (searched recursively for .yaml, .yml and .json) or "-"
// for the given stdin reader. Multi-document YAML and List kinds are expanded.
func LoadFiles(paths []string, stdin io.Reader) (*Files, error) {
	f := &Files{secrets: map[string]*unstructured.Unstructured{}}
	for _, p := range paths {
		if p == "-" {
			if err := f.decode(stdin, "stdin"); err != nil {
				return nil, err
			}
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			if err := f.loadFile(p); err != nil {
				return nil, err
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".yaml", ".yml", ".json":
				return f.loadFile(path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return f, nil
}

func (f *Files) loadFile(path string) error {
	fh, err := os.Open(path)
	if err != nil {
		return err
	}
	defer fh.Close()
	return f.decode(fh, path)
}

func (f *Files) decode(r io.Reader, name string) error {
	dec := yaml.NewYAMLOrJSONDecoder(r, 4096)
	for {
		var raw map[string]interface{}
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("%s: %w", name, err)
		}
		if len(raw) == 0 {
			continue
		}
		obj := &unstructured.Unstructured{Object: raw}
		if obj.IsList() {
			if err := obj.EachListItem(func(item runtimeObject) error {
				f.add(item.(*unstructured.Unstructured))
				return nil
			}); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			continue
		}
		if obj.GetKind() == "" {
			// A JSON Web Key Set, such as a saved copy of /openid/v1/jwks,
			// or a Talos machine configuration.
			if keys := issuerKeys(raw); keys != nil {
				f.add(keys)
			} else if talos := talosMachineConfig(raw); talos != nil {
				f.add(talos)
			}
			continue
		}
		f.add(obj)
	}
}

func (f *Files) add(o *unstructured.Unstructured) {
	if o.GetAPIVersion() == "v1" && o.GetKind() == "Secret" {
		f.secrets[o.GetNamespace()+"/"+o.GetName()] = o
		return
	}
	f.Objects = append(f.Objects, o)
}

// GetCertificate serves a Secret loaded from the manifests. It reads only the
// first of keys that the Secret has (tls.crt when keys is empty), from data
// (base64) or stringData (plain).
func (f *Files) GetCertificate(namespace, name string, keys []string) (*check.TLSSecret, error) {
	s, ok := f.secrets[namespace+"/"+name]
	if !ok {
		return nil, check.ErrSecretNotFound
	}
	return certificateFrom(s, keys)
}

// GetTLSSecret is GetCertificate for tls.crt.
func (f *Files) GetTLSSecret(namespace, name string) (*check.TLSSecret, error) {
	return f.GetCertificate(namespace, name, nil)
}

// HasSecrets reports whether any Secret manifests were loaded.
func (f *Files) HasSecrets() bool { return len(f.secrets) > 0 }

func certificateFrom(s *unstructured.Unstructured, keys []string) (*check.TLSSecret, error) {
	if len(keys) == 0 {
		keys = []string{"tls.crt"}
	}
	typ, _, _ := unstructured.NestedString(s.Object, "type")
	for _, k := range keys {
		if !check.IsCertificateKey(k) {
			return nil, fmt.Errorf("refusing to read Secret key %q, it is not a certificate key", k)
		}
		if v, ok, _ := unstructured.NestedString(s.Object, "stringData", k); ok && v != "" {
			return &check.TLSSecret{Type: typ, CertPEM: []byte(v)}, nil
		}
		enc, _, _ := unstructured.NestedString(s.Object, "data", k)
		if enc == "" {
			continue
		}
		pem, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", k, err)
		}
		return &check.TLSSecret{Type: typ, CertPEM: pem}, nil
	}
	return nil, fmt.Errorf("secret has no %s", strings.Join(keys, " or "))
}
