package inventory

import "net/netip"

// CNAMEShared reports whether a name resolving to the address leads, through its CNAME chain, to
// a listed provider: evidence that the address is a shared provider's (a CDN, load balancer or
// App Service frontend) even where its AS says only that it is a hyperscaler's. It changes no
// other answer.
func (i *Inventory) CNAMEShared(a netip.Addr) bool {
	_, ok := i.cnameShared[a.Unmap()]
	return ok
}
