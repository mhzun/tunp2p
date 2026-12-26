//go:build windows

package app

import (
	"strings"
	"sync"

	"golang.org/x/sys/windows/registry"
)

// windowsProductName reads the marketing name and the build number out of the
// registry, because that is the pair the user sees in winver and in a bug report.
//
// It is cached: the presence report and the info page both ask, and a value that
// cannot change while the process is running should not be read twice.
func windowsProductName() string {
	windowsProduct.once.Do(func() {
		windowsProduct.text = readProductName()
	})
	return windowsProduct.text
}

func readProductName() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()

	name, _, err := key.GetStringValue("ProductName")
	if err != nil || strings.TrimSpace(name) == "" {
		return ""
	}
	// Windows 11 reports itself as "Windows 10 Pro" in ProductName for
	// compatibility; DisplayVersion carries the release and CurrentBuild the
	// number, so the name is rewritten only when the build proves it.
	build, _, _ := key.GetStringValue("CurrentBuild")
	if isWindows11Build(build) {
		name = strings.Replace(name, "Windows 10", "Windows 11", 1)
	}
	parts := []string{strings.TrimSpace(name)}
	if build = strings.TrimSpace(build); build != "" {
		parts = append(parts, build)
	}
	return strings.Join(parts, " ")
}

// isWindows11Build is the 22000 floor Microsoft itself documents for the
// rebrand, which is more reliable than the product name the key reports.
func isWindows11Build(raw string) bool {
	var n int
	for _, r := range raw {
		if r < '0' || r > '9' {
			return false
		}
		n = n*10 + int(r-'0')
	}
	return n >= 22000
}

var windowsProduct struct {
	once sync.Once
	text string
}
