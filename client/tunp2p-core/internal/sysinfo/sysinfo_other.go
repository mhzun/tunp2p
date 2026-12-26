//go:build !windows

package sysinfo

// tokenFlags has no meaning off Windows; the core only ever runs elevated on
// Windows, so this path reports that it cannot tell.
func tokenFlags() (elevated, admin bool, err error) {
	return false, false, errNotImplemented
}
