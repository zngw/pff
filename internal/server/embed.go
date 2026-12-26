package server

import "embed"

//go:embed templates/*.html static/*.css static/*.ico
var embedFS embed.FS
