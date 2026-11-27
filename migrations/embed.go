// Package migrations holds the SQL files applied at startup.
package migrations

import "embed"

// FS is the ordered set of *.sql files in this directory.
//
//go:embed *.sql
var FS embed.FS
