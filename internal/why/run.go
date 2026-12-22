package why

import (
	"context"
	"time"
)

// Env is the outside world the checks look at.
type Env struct{}

// Run checks the target.
func Run(ctx context.Context, t Target, timeout time.Duration, env Env) Result {
	return Result{Schema: 1, Target: t.String(), Notes: []string{}, Checks: []Check{}}
}
