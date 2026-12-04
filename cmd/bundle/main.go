package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/aquasecurity/trivy-checks/internal/bundler"
)

func main() {
	root := flag.String("root", ".", "Root directory containing files to bundle")
	output := flag.String("out", "bundle.tar.gz", "Output archive file path")
	flag.Parse()

	log.Printf("Building bundle from root %q to %q", *root, *output)
	if err := buildBundle(*root, *output); err != nil {
		log.Fatalf("Error: %v", err)
	}
	log.Printf("Bundle %q successfully created", *output)
}

func buildBundle(root, outFile string) error {
	b := bundler.New(".", os.DirFS(root))

	f, err := os.Create(outFile)
	if err != nil {
		return fmt.Errorf("create archive file: %w", err)
	}

	if err := b.Build(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("build bundle: %w", err)
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("close archive file: %w", err)
	}
	return nil
}
