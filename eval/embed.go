// Package eval embeds the data-class registry so every component (policy
// compiler, detectors, evaluation tools) validates against the same taxonomy.
package eval

import _ "embed"

// ClassesYAML is eval/classes.yaml.
//
//go:embed classes.yaml
var ClassesYAML []byte
