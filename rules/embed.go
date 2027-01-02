// Package rulepack holds the detection rules that are built into the binaries.
package rulepack

import "embed"

// FS is the rules folder, with the field mapping and the samples.
//
//go:embed wes-mapping.yaml agent
var FS embed.FS
