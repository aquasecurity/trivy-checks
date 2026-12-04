package bundler

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"log"
	"path/filepath"
	"strings"
	"time"
)

type copyJob struct {
	from string
	to   string
}

type bundleFile struct {
	src string
	dst string // path relative to the bundle root
}

// FileFilter is a function that determines whether a given file path
// should be included (returns true) or excluded (returns false) from the bundle.
type FileFilter func(path string) bool

// PlainTransform modifies the raw bytes of a file before it is added to the bundle.
type PlainTransform func(path string, raw []byte) []byte

// Bundler is responsible for preparing and archiving a bundle of files from a root directory
type Bundler struct {
	root            string
	fsys            fs.FS
	prefix          string // Prefix path inside the archive, e.g. "bundle"
	filters         []FileFilter
	plainTransforms []PlainTransform

	jobs []copyJob
	// files keeps the walk order, so the archive lists files in the same order on every build
	files []bundleFile
}

type Option func(*Bundler)

// WithFilters adds additional FileFilters to control which files are included.
func WithFilters(filters ...FileFilter) Option {
	return func(b *Bundler) {
		b.filters = append(b.filters, filters...)
	}
}

// WithPlainTransforms adds one or more PlainTransform functions to the Bundler.
// Transforms are applied in order to files before bundling.
func WithPlainTransforms(transforms ...PlainTransform) Option {
	return func(b *Bundler) {
		b.plainTransforms = append(b.plainTransforms, transforms...)
	}
}

// New creates a new Bundler instance rooted at at the given directory and using the provided fs.FS.
func New(root string, fsys fs.FS, opts ...Option) *Bundler {
	b := &Bundler{
		root:    root,
		fsys:    fsys,
		prefix:  "",
		filters: defaultFilters(),
		jobs: []copyJob{
			{"checks/kubernetes", "policies/kubernetes/policies"},
			{"checks/cloud", "policies/cloud/policies"},
			{"checks/docker", "policies/docker/policies"},

			{"lib/kubernetes", "policies/kubernetes/lib"},
			{"lib/cloud", "policies/cloud/lib"},
			{"lib/docker", "policies/docker/lib"},
			{"lib/test", "policies/test/lib"},

			{"commands/kubernetes", "commands/kubernetes"},
			{"commands/config", "commands/config"},

			{"pkg/compliance", "specs/compliance"},
		},
	}

	for _, opt := range opts {
		opt(b)
	}
	return b
}

func defaultFilters() []FileFilter {
	return []FileFilter{
		func(path string) bool {
			// Excluding YAML only for the checks directory
			if !strings.HasPrefix(path, "checks") {
				return true
			}
			ext := filepath.Ext(path)
			return ext == ".rego"
		},
		func(path string) bool {
			ext := filepath.Ext(path)
			return ext != ".go" && ext != ".md"
		},
		func(path string) bool {
			return !strings.HasSuffix(path, "_test.rego")
		},
	}
}

// Build prepares the list of files to archive and writes
// the resulting archive as a compressed tar.gz to the provided io.Writer.
func (b *Bundler) Build(w io.Writer) error {
	if err := b.prepareFiles(); err != nil {
		return err
	}

	return b.archive(w)
}

// prepareFiles scans the root directory, applies filters, and prepares the list of files to be archived
func (b *Bundler) prepareFiles() error {
	b.files = nil
	for _, job := range b.jobs {
		rootPath := filepath.Join(b.root, job.from)
		var jobCount int
		walkFn := func(path string, info fs.DirEntry, err error) error {
			if err != nil {
				return err
			}

			if info.IsDir() {
				return nil
			}

			rel, err := filepath.Rel(b.root, path)
			if err != nil {
				return err
			}

			for _, f := range b.filters {
				if !f(rel) {
					return nil
				}
			}

			// A symlink would be stored as the contents of its target, which may lie outside the repository.
			if !info.Type().IsRegular() {
				return fmt.Errorf("%s is not a regular file", path)
			}

			relToJobFrom, err := filepath.Rel(rootPath, path)
			if err != nil {
				return err
			}
			b.files = append(b.files, bundleFile{
				src: path,
				dst: filepath.ToSlash(filepath.Join(job.to, relToJobFrom)),
			})
			jobCount++
			return nil
		}

		if err := fs.WalkDir(b.fsys, rootPath, walkFn); err != nil {
			return err
		}

		log.Printf("Prepared %d files from %q to %q", jobCount, rootPath, job.to)
	}

	return nil
}

// archive writes all prepared files into a compressed tar.gz archive
func (b *Bundler) archive(w io.Writer) error {
	gw := gzip.NewWriter(w)
	tw := tar.NewWriter(gw)

	var added int
	for _, f := range b.files {
		err := b.addFileToTar(tw, f.src, b.prefix+f.dst)
		if err != nil {
			return fmt.Errorf("add file to tar: %w", err)
		}
		added++
	}

	if err := tw.Close(); err != nil {
		return fmt.Errorf("close tar: %w", err)
	}
	if err := gw.Close(); err != nil {
		return fmt.Errorf("close gzip: %w", err)
	}

	log.Printf("Added %d files to archive", added)
	return nil
}

func (b *Bundler) addFileToTar(tw *tar.Writer, src, dst string) error {
	data, err := fs.ReadFile(b.fsys, src)
	if err != nil {
		return fmt.Errorf("read file: %w", err)
	}

	for _, transform := range b.plainTransforms {
		data = transform(src, data)
	}

	// Mode, owner and time are not taken from the file system, so the same
	// sources give the same archive regardless of when and where they were checked out.
	header := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     dst,
		Mode:     0o644,
		Size:     int64(len(data)),
		ModTime:  time.Unix(0, 0),
	}
	if err := tw.WriteHeader(header); err != nil {
		return fmt.Errorf("write header: %w", err)
	}

	if _, err := tw.Write(data); err != nil {
		return fmt.Errorf("write data: %w", err)
	}

	return nil
}
