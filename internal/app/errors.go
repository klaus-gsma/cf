package app

import "fmt"

type exitError struct {
	code    int
	message string
	prefix  bool
}

func (e *exitError) Error() string { return e.message }

func failf(format string, args ...any) error {
	return &exitError{code: 1, message: fmt.Sprintf(format, args...), prefix: true}
}

func exitf(code int, format string, args ...any) error {
	return &exitError{code: code, message: fmt.Sprintf(format, args...), prefix: true}
}

func plainExitf(code int, format string, args ...any) error {
	return &exitError{code: code, message: fmt.Sprintf(format, args...), prefix: false}
}

func silentExit(code int) error { return &exitError{code: code} }
