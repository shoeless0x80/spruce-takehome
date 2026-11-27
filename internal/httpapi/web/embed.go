package web

import "embed"

// FS holds the browser pages. They are static files, not templates.
//
//go:embed recover.html cancel.html demo.html app.css app.js
var FS embed.FS
