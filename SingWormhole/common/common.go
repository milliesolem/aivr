// Minimal shim for github.com/sagernet/sing/common.
//
// sing's common.Error is a tiny error helper (it returns the error operand,
// discarding any byte-count from io.Copy). This variadic shim reproduces that
// behaviour so the vendored call `common.Error(io.Copy(...))` compiles and
// propagates the write error unchanged.
package common

func Error(args ...any) error {
	for i := len(args) - 1; i >= 0; i-- {
		if err, ok := args[i].(error); ok {
			return err
		}
	}
	return nil
}
