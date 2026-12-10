// Minimal shim for github.com/sagernet/sing/common/exceptions.
package exceptions

import "fmt"

func New(args ...any) error { return fmt.Errorf("%s", fmt.Sprint(args...)) }
