package app

import "embed"

// embeddedAssets contains the shell definitions and API completion catalog.
//
//go:embed assets/completions/*
var embeddedAssets embed.FS

//go:embed assets/help/config.txt
var configHelpText string
