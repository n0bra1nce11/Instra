package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/instra/internal/api"
	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/auth"
	"github.com/n0bra1nce11/instra/internal/config"
	"github.com/n0bra1nce11/instra/internal/webui"
)

func (c *command) uiCmd() *cobra.Command {
	var address string
	cmd := &cobra.Command{Use: "ui", Short: "Start the local web workspace", Args: noArgs,
		Long: `Starts the web workspace on a loopback address and prints a sign-in link. The
link works once, for five minutes. The workspace stops when you press Ctrl-C.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if address != "" {
				if err := config.LoopbackAddress(address); err != nil {
					return usageError("--address: %w", err)
				}
			}
			return c.serve(cmd.Context(), address)
		}}
	cmd.Flags().StringVar(&address, "address", "", "loopback address and port (default 127.0.0.1:9877)")
	return cmd
}

func (c *command) serve(ctx context.Context, address string) error {
	a, err := c.open(ctx, true)
	if err != nil {
		return err
	}
	if address == "" {
		address = a.Config.UI.Address
	}
	l, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("cannot start the workspace: %w; choose another port with --address", err)
	}
	defer l.Close()
	m := auth.New(time.Duration(a.Config.UI.IdleMinutes) * time.Minute)
	s, err := api.New(a, m, api.Options{Address: l.Addr().String(), Files: webui.Files(), Log: a.Log})
	if err != nil {
		return err
	}
	defer s.Close()
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 20 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10,
		ErrorLog: log.New(slogWriter{a.Log}, "", 0)}
	link := func() string { return "http://" + l.Addr().String() + "/#token=" + m.Issue() }
	if c.json {
		if err := c.writeJSON(object{"schema_version": assessment.SchemaVersion, "url": link()}); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(c.out, "Instra workspace: %s\n\nThe link works once, for five minutes. Do not share it.\n", link())
		if isTerminal(c.stdin) {
			fmt.Fprintln(c.out, "Press Enter for a new link, or Ctrl-C to stop.")
			go c.newLinks(link)
		}
	}
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(l) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	s.Close() // cancels work first, so that requests can finish
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(stop); err != nil {
		srv.Close() //nolint:errcheck // already stopping
	}
	if err := <-failed; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (c *command) newLinks(link func() string) {
	in := bufio.NewScanner(io.Reader(c.stdin))
	for in.Scan() {
		fmt.Fprintln(c.out, link())
	}
}

type slogWriter struct{ log *slog.Logger }

func (w slogWriter) Write(p []byte) (int, error) {
	w.log.Debug("http server", "message", string(p))
	return len(p), nil
}
