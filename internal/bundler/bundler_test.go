package bundler_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/aquasecurity/trivy-checks/internal/bundler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBundlerBuild(t *testing.T) {
	fsys := fstest.MapFS{
		"checks/kubernetes/policy.rego":      &fstest.MapFile{Data: []byte("package kubernetes")},
		"checks/kubernetes/policy.yaml":      &fstest.MapFile{Data: []byte("should be filtered out")},
		"checks/kubernetes/policy_test.rego": &fstest.MapFile{Data: []byte("should be filtered out")},
		"checks/docker/policy.rego":          &fstest.MapFile{Data: []byte("package docker")},
		"checks/cloud/check.go":              &fstest.MapFile{Data: []byte("should be filtered out")},
		"checks/cloud/policy.rego":           &fstest.MapFile{Data: []byte("package cloud")},
		"lib/docker/libfile.rego":            &fstest.MapFile{Data: []byte("lib content")},
		"lib/kubernetes/libfile.rego":        &fstest.MapFile{Data: []byte("lib content")},
		"lib/cloud/libfile.rego":             &fstest.MapFile{Data: []byte("lib content")},
		"lib/test/libfile.rego":              &fstest.MapFile{Data: []byte("lib content")},
		"commands/kubernetes/test.yaml":      &fstest.MapFile{Data: []byte("command")},
		"commands/config/test.yaml":          &fstest.MapFile{Data: []byte("command")},
		"pkg/compliance/test.yaml":           &fstest.MapFile{Data: []byte("compliance")},
		"pkg/compliance/README.md":           &fstest.MapFile{Data: []byte("should be filtered out")},
	}

	b := bundler.New(".", fsys)

	var buf bytes.Buffer
	require.NoError(t, b.Build(&buf))
	require.NotEmpty(t, buf.Len())

	gr, err := gzip.NewReader(&buf)
	require.NoError(t, err)
	defer gr.Close()

	tr := tar.NewReader(gr)

	foundFiles := make(map[string]bool)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		foundFiles[hdr.Name] = true
	}

	t.Log(foundFiles)

	expectedFiles := []string{
		"policies/kubernetes/policies/policy.rego",
		"policies/kubernetes/lib/libfile.rego",
		"policies/docker/policies/policy.rego",
		"policies/docker/lib/libfile.rego",
		"policies/cloud/policies/policy.rego",
		"policies/cloud/lib/libfile.rego",
		"policies/test/lib/libfile.rego",
		"commands/config/test.yaml",
		"commands/kubernetes/test.yaml",
		"specs/compliance/test.yaml",
	}

	assert.Len(t, foundFiles, len(expectedFiles))

	for _, f := range expectedFiles {
		if !foundFiles[f] {
			t.Errorf("Expected file %q in archive, but not found", f)
		}
	}

	notExpectedFiles := []string{
		"policies/kubernetes/policies/policy.yaml",
		"policies/kubernetes/policies/policy_test.rego",
		"policies/cloud/policies/check.go",
		"specs/compliance/README.MD",
	}
	for _, f := range notExpectedFiles {
		if foundFiles[f] {
			t.Errorf("File %q should be filtered out but found in archive", f)
		}
	}

	assert.Equal(t, len(fsys), len(expectedFiles)+len(notExpectedFiles))
}

// bundleFileNames lists regular files in every directory the bundler walks,
// so that a build does not fail on a missing directory.
func bundleFileNames() []string {
	return []string{
		"checks/kubernetes/a.rego",
		"checks/kubernetes/b.rego",
		"checks/cloud/a.rego",
		"checks/docker/a.rego",
		"lib/kubernetes/lib.rego",
		"lib/cloud/lib.rego",
		"lib/docker/lib.rego",
		"lib/test/lib.rego",
		"commands/kubernetes/a.yaml",
		"commands/kubernetes/b.yaml",
		"commands/config/a.yaml",
		"pkg/compliance/a.yaml",
		"pkg/compliance/b.yaml",
	}
}

// MapFS has no owner, so headers are checked on a real directory.
func TestBundlerBuildNormalizesHeaders(t *testing.T) {
	root := t.TempDir()
	modTime := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, name := range bundleFileNames() {
		path := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(name), 0o600))
		require.NoError(t, os.Chmod(path, 0o755))
		require.NoError(t, os.Chtimes(path, modTime, modTime))
	}

	var buf bytes.Buffer
	require.NoError(t, bundler.New(".", os.DirFS(root)).Build(&buf))

	gr, err := gzip.NewReader(&buf)
	require.NoError(t, err)
	defer gr.Close()

	tr := tar.NewReader(gr)
	var count int
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		count++

		assert.EqualValues(t, tar.TypeReg, hdr.Typeflag, hdr.Name)
		assert.Equal(t, int64(0o644), hdr.Mode, hdr.Name)
		assert.True(t, hdr.ModTime.Equal(time.Unix(0, 0)), "%s: mtime %s", hdr.Name, hdr.ModTime)
		assert.Zero(t, hdr.Uid, hdr.Name)
		assert.Zero(t, hdr.Gid, hdr.Name)
		assert.Empty(t, hdr.Uname, hdr.Name)
		assert.Empty(t, hdr.Gname, hdr.Name)
	}
	assert.Len(t, bundleFileNames(), count)
}

func TestBundlerBuildSymlinks(t *testing.T) {
	tests := []struct {
		name    string
		link    string
		wantErr string
	}{
		{
			name:    "symlink to a bundled file",
			link:    "checks/kubernetes/link.rego",
			wantErr: "checks/kubernetes/link.rego is not a regular file",
		},
		{
			name:    "symlink in another bundled directory",
			link:    "lib/cloud/link.rego",
			wantErr: "lib/cloud/link.rego is not a regular file",
		},
		{
			name: "symlink removed by a filter",
			link: "checks/kubernetes/link.go",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := fstest.MapFS{}
			for _, name := range bundleFileNames() {
				fsys[name] = &fstest.MapFile{Data: []byte(name)}
			}
			fsys[tt.link] = &fstest.MapFile{Data: []byte("../../outside"), Mode: fs.ModeSymlink}

			var buf bytes.Buffer
			err := bundler.New(".", fsys).Build(&buf)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestBundlerBuildIsReproducible(t *testing.T) {
	newFS := func(modTime time.Time, mode fs.FileMode) fstest.MapFS {
		fsys := fstest.MapFS{}
		for _, name := range bundleFileNames() {
			fsys[name] = &fstest.MapFile{Data: []byte(name), ModTime: modTime, Mode: mode}
		}
		return fsys
	}

	build := func(fsys fs.FS) []byte {
		var buf bytes.Buffer
		require.NoError(t, bundler.New(".", fsys).Build(&buf))
		return buf.Bytes()
	}

	first := build(newFS(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), 0o600))
	for range 10 {
		got := build(newFS(time.Now(), 0o755))
		require.Equal(t, first, got)
	}
}
