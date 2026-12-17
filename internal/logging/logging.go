// Package logging sets up the global zerolog logger and tells the log lines
// of one connection from the others. SetGlobalLogger configures the console
// output, WithLocalScope names the part of the code a logger belongs to, and
// the trace ID that a context carries is added to every line logged with it.
// It is a foundation package, so it does not import the OS adapters or the
// layers above it.
package logging

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

const (
	localScopeFieldName = "local_scope"
	traceIDFieldName    = "trace_id"
)

// SetGlobalLogger creates and configures the global zerolog.Logger instance
// based on the application configuration.
func SetGlobalLogger(ctx context.Context, l zerolog.Level, w io.Writer) {
	zerolog.SetGlobalLevel(l)

	// Define the order of parts in the console output.
	// Configure a human-readable console writer.
	consoleWriter := zerolog.ConsoleWriter{
		Out:        w,
		TimeFormat: time.RFC3339,
		// FormatPrepare intercepts fields just before printing
		// to apply custom formatting, like the semicolon after the local scope.
		FormatPrepare: func(m map[string]any) error {
			if v, ok := m[traceIDFieldName].(string); ok && v != "" {
				m[traceIDFieldName] = v
			} else {
				// If trace_id is not present or is empty, ensure the value is an empty string
				// to prevent zerolog from printing a nil-related error.
				m[traceIDFieldName] = ""
			}

			if v, ok := m[localScopeFieldName].(string); ok && v != "" {
				m[localScopeFieldName] = fmt.Sprintf("%s;", v)
			} else {
				// Do the same for scope for consistency.
				m[localScopeFieldName] = ""
			}

			if v, ok := m["message"].(string); ok && v != "" {
				m["message"] = fmt.Sprintf("%s;", v)
			} else {
				// Do the same for scope for consistency.
				m["message"] = ""
			}

			return nil
		},
		// Exclude the raw field names since we have already formatted them
		// in FormatPrepare. This prevents duplicate output (e.g., local_scope="SCOPE").
		FieldsExclude: []string{
			traceIDFieldName,
			localScopeFieldName,
		},
		PartsOrder: []string{
			zerolog.LevelFieldName,
			zerolog.TimestampFieldName,
			traceIDFieldName, // Custom fields are placed before the message.
			localScopeFieldName,
			zerolog.MessageFieldName,
		},
	}

	// Create the base logger instance with the console writer and attach the hook.
	logger := zerolog.New(consoleWriter).Hook(ctxHook{})

	log.Logger = logger.With().Timestamp().Ctx(ctx).Logger()
}

func WithLocalScope(
	ctx context.Context,
	logger zerolog.Logger,
	localScope string,
) zerolog.Logger {
	return logger.With().Ctx(ctx).Str(localScopeFieldName, localScope).Logger()
}

// ctxHook implements the zerolog.Hook interface.
// Its Run method is called for every log event, allowing us to
// automatically extract values from the context.
type ctxHook struct{}

// Run extracts request-scoped values (trace_id) from the context
// and adds them to the log event automatically.
// This hook is triggered only if .Ctx(ctx) is added to the log chain.
func (h ctxHook) Run(e *zerolog.Event, level zerolog.Level, msg string) {
	// Check if a context was attached to the event using .Ctx(ctx).
	ctx := e.GetCtx()
	if ctx == nil {
		return
	}

	// Request-scoped values like trace_id.
	// Scope is expected to be added at the component's creation time.
	traceID, _ := TraceIDFromContext(ctx)
	e.Str(traceIDFieldName, traceID)
}
