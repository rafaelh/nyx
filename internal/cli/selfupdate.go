package cli

import (
	"context"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/selfupdate"
	"github.com/rafaelh/nyx/internal/term/palette"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// updateStart starts the self-update of a run of nyx setup or nyx view, under ctx. It returns
// the command that delivers the update's banner to the screens, nil when the update does not
// run, and the function that cancels the update, waits for it and closes its network session.
type updateStart func(ctx context.Context) (tea.Cmd, func())

// selfUpdate is the updateStart of nyx setup and nyx view. It reads the self-update, relay, dns
// and sources settings from the config file at path (the default file when it is ""), a
// file the user named when explicit. The update runs only for a build stamped vX.Y.Z with an
// executable to replace, while self_update is on and those settings can be read.
func (inv *invocation) selfUpdate(path string, explicit bool) updateStart {
	return func(ctx context.Context) (tea.Cmd, func()) {
		d := inv.d
		if d.Executable == nil || !selfupdate.Strict(d.Version) {
			return nil, func() {}
		}
		update, err := config.LoadSelfUpdate(path, explicit, d.Env)
		if err != nil || !update.Enabled {
			return nil, func() {}
		}
		k := newThreatKeeper(d)
		k.configPath, k.configNamed = path, explicit
		network, err := k.loadNetwork()
		if err != nil {
			return nil, func() {}
		}
		ns := k.openNetwork(network, relayRedactor(network.Relay))
		ctx, cancel := context.WithCancel(ctx)
		results := make(chan selfupdate.Result, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			res := selfupdate.Run(ctx, selfupdate.Options{
				HTTP: ns.Egress().Clients(false, selfupdate.Hosts()).ThirdParty,
				Repo: update.Repo, Version: d.Version, Executable: d.Executable, NoFsync: d.NoFsync,
			})
			select {
			case results <- res:
			case <-ctx.Done():
			}
		}()
		depth := inv.st.out.Depth
		wait := func() tea.Msg {
			select {
			case res := <-results:
				return updateBanner(depth, res)
			case <-ctx.Done():
				return nil
			}
		}
		return wait, func() { cancel(); <-done; ns.Close() }
	}
}

// updateBanner is the BannerMsg that shows res, or nil when there is nothing to show.
func updateBanner(d palette.Depth, res selfupdate.Result) tea.Msg {
	var role string
	switch res.Outcome {
	case selfupdate.Nothing:
		return nil
	case selfupdate.Installed:
		role = screen.RoleGood
	case selfupdate.Failed:
		role = screen.RoleCaution
	}
	return screen.BannerMsg{Banner: screen.Line{screen.Paint(d, role, res.Message())}}
}
