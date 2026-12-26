// Package web holds the console's single-page front end.
//
// It is embedded rather than served from disk: an operator upgrading the binary should
// not have to also ship a folder of static files and get to choose whether the nginx
// root happens to be right.
package web

import (
	"embed"
	"io/fs"
)

//go:embed index.html
var files embed.FS

// Files is the read-only view the handler serves from.
var Files fs.FS = mustSub()

func mustSub() fs.FS {
	sub, err := fs.Sub(files, ".")
	if err != nil {
		panic("console/web: " + err.Error())
	}
	return sub
}
