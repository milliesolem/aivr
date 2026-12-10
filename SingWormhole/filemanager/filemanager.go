// Minimal shim for github.com/sagernet/sing/service/filemanager.
// Only the functions used by the vendored server_resources.go are provided;
// each is a thin wrapper over the corresponding os.* call.
package filemanager

import (
	"context"
	"os"
)

func BasePath(ctx context.Context, path string) string { return path }

func ReadDir(ctx context.Context, path string) ([]os.DirEntry, error) {
	return os.ReadDir(path)
}

func MkdirAll(ctx context.Context, path string, perm os.FileMode) error {
	return os.MkdirAll(path, perm)
}

func Create(ctx context.Context, name string) (*os.File, error) {
	return os.Create(name)
}

func CreateTemp(ctx context.Context, pattern string) (*os.File, error) {
	return os.CreateTemp("", pattern)
}

func Remove(ctx context.Context, name string) error { return os.Remove(name) }

func RemoveAll(ctx context.Context, path string) error { return os.RemoveAll(path) }
