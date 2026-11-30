//go:build !unix

package guard

import (
	"context"
	"os/exec"
)

const ansibleSupported = false

func ansibleCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, name, args...)
}
