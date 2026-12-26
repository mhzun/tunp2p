//go:build !windows

package app

// windowsProductName has nothing to read off a non-Windows host. The core only
// ever runs on Windows, but the package has to compile elsewhere for the tests.
func windowsProductName() string { return "" }
