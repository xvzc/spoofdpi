package interrupt

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestError_ExitStatus(t *testing.T) {
	for sig, want := range map[os.Signal]int{
		syscall.SIGINT:  130,
		syscall.SIGTERM: 143,
		syscall.SIGHUP:  129,
		nil:             130,
	} {
		assert.Equal(t, want, (&Error{Signal: sig}).ExitStatus(), sig)
	}
}

func TestError_Message(t *testing.T) {
	assert.Equal(
		t,
		"interrupted by SIGINT",
		(&Error{Signal: syscall.SIGINT}).Error(),
	)
	assert.Equal(
		t,
		"interrupted by SIGTERM",
		(&Error{Signal: syscall.SIGTERM}).Error(),
	)
	assert.Equal(
		t,
		"interrupted by SIGHUP",
		(&Error{Signal: syscall.SIGHUP}).Error(),
	)
	assert.Equal(t, "interrupted", (&Error{}).Error())
}

func TestCause(t *testing.T) {
	t.Run("signal", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(&Error{Signal: syscall.SIGTERM})

		var interrupted *Error
		require.True(t, errors.As(Cause(ctx), &interrupted))
		assert.Equal(t, syscall.SIGTERM, interrupted.Signal)
	})
	t.Run("parent cancelled", func(t *testing.T) {
		parent, cancel := context.WithCancel(context.Background())
		ctx, stop := OnSignal(parent)
		defer stop()
		cancel()
		<-ctx.Done()

		var interrupted *Error
		require.True(t, errors.As(Cause(ctx), &interrupted))
		assert.Nil(t, interrupted.Signal)
	})
}
