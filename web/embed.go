// Package web embeds the pages and assets into the server binary, so the
// container needs no files of its own at runtime.
package web

import "embed"

//go:embed static templates
var Files embed.FS
