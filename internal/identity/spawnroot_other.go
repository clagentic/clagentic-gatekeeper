//go:build !linux

package identity

// volatileFilesystem has no statfs magic to read off Linux; only the
// RUNTIME_DIRECTORY check applies.
func volatileFilesystem(string) (string, bool) { return "", false }
