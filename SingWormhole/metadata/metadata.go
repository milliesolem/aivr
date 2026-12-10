// Minimal shim for github.com/sagernet/sing/common/metadata.
package metadata

type Socksaddr struct{}

func ParseSocksaddr(string) Socksaddr { return Socksaddr{} }
