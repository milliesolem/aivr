// Minimal shim for github.com/sagernet/sing/common/ntp.
package ntp

import (
	"context"
	"time"
)

func TimeFuncFromContext(ctx context.Context) func() time.Time { return time.Now }
