package scan

import (
	"context"
	"the_almighty/internal/types"
)

// Module is the common interface every recon module implements.
type Module interface {
	Name() string
	Run(ctx context.Context, target string) types.ModuleResult
}
