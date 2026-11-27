// Package scripts has no enclosing go.mod: the tool must label its
// effective version as unknown rather than guess.
package scripts

func orphanClosure(tenantIDs []string) {
	for _, id := range tenantIDs {
		go func() {
			_ = id
		}()
	}
}
