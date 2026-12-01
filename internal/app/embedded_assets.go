package app

import "embed"

// embeddedAssets contains the CLI's maintained help, shell completion
// definitions, and API completion catalog.
//
//go:embed assets/completions/* assets/help/*
var embeddedAssets embed.FS
