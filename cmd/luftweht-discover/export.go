package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/donovan-jasper/luftweht/internal/store"
	"github.com/donovan-jasper/luftweht/internal/web"
	"github.com/spf13/cobra"
)

func (a *app) export() *cobra.Command {
	var format, out string
	cmd := &cobra.Command{
		Use:   "export -d FILE --format FORMAT [-o OUT]",
		Short: "Write the results to a file; works while a scan is running",
		Long: "Write the results. FORMAT is:\n" +
			"  hosts          lines for /etc/hosts: the hosts that answered and have a name\n" +
			"  hosts-command  a command to paste that puts those lines into /etc/hosts\n" +
			"  report         one HTML page to read or print\n" +
			"  csv, json      every address known\n" +
			"The database is only read.",
		Args: cobra.NoArgs,
	}
	db := database(cmd)
	cmd.Flags().StringVar(&format, "format", "", "hosts, hosts-command, report, csv or json")
	cmd.Flags().StringVarP(&out, "output", "o", "", "file to write, readable by its owner only (default: standard output)")
	cmd.RunE = func(_ *cobra.Command, _ []string) error {
		if *db == "" {
			return errors.New("name the database with -d")
		}
		if err := notTheDatabase(out, *db); err != nil {
			return err
		}
		s, err := store.OpenReadOnly(*db)
		if err != nil {
			return err
		}
		defer s.Close()
		// All of it is made before any is written, so a failure leaves no half file.
		var b bytes.Buffer
		if err := web.Export(s, format, &b); err != nil {
			return err
		}
		if out == "" {
			_, err = a.out.Write(b.Bytes())
			return err
		}
		return os.WriteFile(out, b.Bytes(), 0o600)
	}
	return cmd
}

// notTheDatabase refuses to write over the database or a file that belongs to it.
func notTheDatabase(out, db string) error {
	if out == "" {
		return nil
	}
	target, err := os.Stat(out)
	if err != nil {
		return nil // nothing is there to lose
	}
	for _, suffix := range []string{"", "-wal", "-shm", ".lock"} {
		if info, err := os.Stat(db + suffix); err == nil && os.SameFile(info, target) {
			return fmt.Errorf("%s belongs to the database; name another output file", out)
		}
	}
	return nil
}
