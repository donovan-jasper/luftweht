// Command luftweht-discover finds every host in scope and shows the results on
// a dashboard. "scan" runs as root; "serve" does not; they share one database.
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode"

	"github.com/donovan-jasper/luftweht/internal/discover"
	"github.com/donovan-jasper/luftweht/internal/store"
	"github.com/donovan-jasper/luftweht/internal/web"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	adPasswordEnv = "LUFTWEHT_AD_PASSWORD"
	passwordEnv   = "LUFTWEHT_PASSWORD"
)

// app is what the commands ask of the process, so that tests can replace it.
type app struct {
	in          io.Reader
	out, errOut io.Writer
	getenv      func(string) string
	unsetenv    func(string)
	euid        func() int
	system      func(nmapBin string) discover.System
}

func main() {
	a := &app{in: os.Stdin, out: os.Stdout, errOut: os.Stderr, getenv: os.Getenv,
		unsetenv: func(k string) { os.Unsetenv(k) }, euid: os.Geteuid, system: discover.DefaultSystem}
	err := a.command().run(context.Background(), os.Args[1:])
	switch {
	case err == nil:
	case errors.Is(err, context.Canceled):
		os.Exit(130)
	case errors.Is(err, discover.ErrIncomplete):
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type command struct{ root *cobra.Command }

func (c command) run(ctx context.Context, args []string) error {
	c.root.SetArgs(args)
	return c.root.ExecuteContext(ctx)
}

func (a *app) command() command {
	root := &cobra.Command{Use: "luftweht-discover", Short: "Find every host in scope and show it to the team",
		SilenceUsage: true, SilenceErrors: true}
	root.SetOut(a.out)
	root.SetErr(a.errOut)
	user := &cobra.Command{Use: "user", Short: "Manage dashboard accounts"}
	user.AddCommand(a.userAdd())
	root.AddCommand(a.scan(), a.serve(), a.export(), user)
	return command{root}
}

// interruptible is cancelled by the first Ctrl-C; a second one kills.
func interruptible(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

// database adds the -d flag.
func database(cmd *cobra.Command) *string {
	return cmd.Flags().StringP("database", "d", "", "database file of this engagement")
}

// open creates or reopens a database. Under sudo, a new one is given to the
// user who ran sudo, so that "serve" can open it without root.
func (a *app) open(path string) (*store.Store, error) {
	if path == "" {
		return nil, errors.New("name the database with -d")
	}
	uid, uerr := strconv.Atoi(a.getenv("SUDO_UID"))
	gid, gerr := strconv.Atoi(a.getenv("SUDO_GID"))
	if a.euid() == 0 && uerr == nil && gerr == nil && uid > 0 {
		// The owner is set before SQLite creates its side files, which copy it.
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		switch {
		case err == nil:
			err = errors.Join(f.Chown(uid, gid), f.Close())
			if err != nil {
				return nil, err
			}
		case !errors.Is(err, os.ErrExist):
			return nil, err
		}
	}
	return store.Open(path)
}

// lock stops a second scan of the same database, which would probe every
// machine twice over.
func lock(path string) (release func(), err error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another scan is using %s", path)
	}
	return func() { f.Close() }, nil
}

// secret takes a password from the environment, which it then clears so that no
// child process inherits it, or asks for it.
func (a *app) secret(env, prompt string, confirm bool) (string, error) {
	if v := a.getenv(env); v != "" {
		a.unsetenv(env)
		return v, nil
	}
	file, ok := a.in.(*os.File)
	if !ok || !term.IsTerminal(int(file.Fd())) {
		line, err := bufio.NewReader(a.in).ReadString('\n')
		if line = strings.TrimRight(line, "\r\n"); line != "" {
			return line, nil
		}
		return "", fmt.Errorf("no password: set %s or type it at a terminal (%w)", env, err)
	}
	ask := func(prompt string) (string, error) {
		fmt.Fprint(a.errOut, prompt+": ")
		b, err := term.ReadPassword(int(file.Fd()))
		fmt.Fprintln(a.errOut)
		return string(b), err
	}
	first, err := ask(prompt)
	if err != nil || !confirm {
		return first, err
	}
	second, err := ask("Again")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the passwords differ")
	}
	return first, nil
}

// lockedWriter lets several goroutines write.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (a *app) scan() *cobra.Command {
	var c discover.Config
	var plan, unprivileged bool
	var adCA string
	cmd := &cobra.Command{
		Use:   "scan -d FILE TARGET...",
		Short: "Discover hosts and ports; run it again to continue",
		Long: "Discover hosts and ports. TARGET is a CIDR, an address or a.b.c.d-e.\n" +
			"Proven work is never repeated: run the same command to continue.",
	}
	db := database(cmd)
	f := cmd.Flags()
	f.StringSliceVar(&c.Exclude, "exclude", nil, "addresses never to probe")
	f.StringVar(&c.ExcludePorts, "exclude-ports", "", "ports never to probe, e.g. 9100,U:161")
	f.StringSliceVar(&c.Careful, "careful", nil, "addresses to probe slowly")
	f.StringSliceVar(&c.OT, "ot", nil, "operational technology addresses")
	f.StringVar(&c.OTPorts, "ot-ports", "", "the only ports to probe in OT ranges, e.g. 80,502,U:47808")
	f.StringSliceVar(&c.Known, "known", nil, "known open TCP port used as a canary, IP:PORT")
	f.IntVar(&c.Ceiling, "ceiling", 0, "probes a second on shared paths (default 1000, or 200 with --vpn)")
	f.BoolVar(&c.VPN, "vpn", false, "the targets are reached over a VPN")
	f.BoolVar(&c.NoUDP, "no-udp", false, "leave UDP out of the sweep and port steps")
	f.StringVar(&c.Iface, "iface", "", "interface to listen on")
	f.StringArrayVar(&c.Imports, "import", nil, "client file, FILE[:FORMAT[:DATE]]")
	f.StringVar(&c.DNS, "dns", "", "DNS server, IP or IP:PORT")
	f.StringVar(&c.Domain, "domain", "", "Active Directory or DNS domain")
	f.StringVar(&c.DC, "dc", "", "domain controller, IP or IP:PORT")
	f.StringVar(&c.ADUser, "ad-user", "", "low-privilege account; password from "+adPasswordEnv+" or a prompt")
	f.StringVar(&adCA, "ad-ca", "", "PEM file that must have signed the domain controller's certificate")
	f.BoolVar(&c.ADInsecure, "ad-insecure", false, "sign in without checking the certificate; whoever answers gets the password")
	f.StringVar(&c.DCName, "dc-name", "", "name the certificate must carry (default: the address dialled; required unless --dc is given)")
	f.BoolVar(&c.ZoneTransfer, "zone-transfer", false, "also ask the DNS server for the whole zone")
	f.BoolVar(&c.NoNXC, "no-nxc", false, "do not run NetExec")
	f.BoolVar(&c.NoPassive, "no-passive", false, "do not listen or read the neighbor table")
	f.IntVar(&c.Parallel, "parallel", 0, "nmap processes side by side (default 16; port scans on attached links, one per address: 256)")
	f.IntVar(&c.Repeat, "repeat", 0, "times to probe silent addresses again")
	f.DurationVar(&c.Every, "every", 0, "wait before each repeat, e.g. 4h")
	f.StringVar(&c.Engagement, "engagement", "", "name shown on the dashboard (default: the database's name)")
	f.BoolVar(&c.Resume, "resume", false, "clear a pause left by an earlier run")
	f.StringVar(&c.NmapBin, "nmap", "nmap", "nmap binary")
	f.BoolVar(&plan, "plan", false, "print the steps, targets and nmap arguments; send nothing")
	f.BoolVar(&unprivileged, "allow-unprivileged", false, "skip the root check (development only)")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		c.Targets = args
		if *db == "" && !plan {
			return errors.New("name the database with -d")
		}
		if c.Engagement == "" && *db != "" {
			c.Engagement = strings.TrimSuffix(filepath.Base(*db), filepath.Ext(*db))
		}
		if !plan && !unprivileged && a.euid() != 0 {
			return errors.New("scan needs root for SYN, UDP and ICMP probes; run it with sudo")
		}
		if adCA != "" {
			pem, err := os.ReadFile(adCA)
			if err != nil {
				return err
			}
			c.ADRoots = x509.NewCertPool()
			if !c.ADRoots.AppendCertsFromPEM(pem) {
				return fmt.Errorf("%s holds no certificate", adCA)
			}
		}
		if !plan {
			if _, err := exec.LookPath(c.NmapBin); err != nil {
				return fmt.Errorf("nmap: %w", err)
			}
		}
		switch {
		case c.ADUser == "":
		case adCA == "" && !c.ADInsecure:
			// Said before the password is asked for.
			return errors.New("--ad-user needs --ad-ca, or --ad-insecure to send the password without checking the certificate")
		case plan:
			c.ADPassword = "not needed for a plan"
		default:
			password, err := a.secret(adPasswordEnv, "Password of "+c.ADUser, false)
			if err != nil {
				return err
			}
			c.ADPassword = password
		}
		a.unsetenv(adPasswordEnv)

		// Everything is checked before the database is created or a packet sent.
		out := &lockedWriter{w: a.out}
		system := a.system(c.NmapBin)
		checked, err := discover.New(nil, c, system, out)
		if err != nil {
			return err
		}
		if plan {
			return checked.Plan()
		}
		db1, err := a.open(*db)
		if err != nil {
			return err
		}
		defer db1.Close()
		release, err := lock(*db)
		if err != nil {
			return err
		}
		defer release()
		engine, err := discover.New(db1, c, system, out)
		if err != nil {
			return err
		}
		ctx, stop := interruptible(cmd.Context())
		defer stop()
		return engine.Run(ctx)
	}
	return cmd
}

func (a *app) userAdd() *cobra.Command {
	var role string
	cmd := &cobra.Command{
		Use:   "add -d FILE NAME",
		Short: "Add a dashboard account, or replace its password",
		Args:  cobra.ExactArgs(1),
	}
	db := database(cmd)
	cmd.Flags().StringVar(&role, "role", "member", "admin or member")
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		name := args[0]
		if role != "admin" && role != "member" {
			return errors.New("the role is admin or member")
		}
		if name == "" || len(name) > 128 || strings.ContainsFunc(name, unicode.IsControl) {
			return errors.New("invalid user name")
		}
		if *db == "" {
			return errors.New("name the database with -d")
		}
		password, err := a.secret(passwordEnv, "Password for "+name+" (12 characters or more)", true)
		if err != nil {
			return err
		}
		hash, err := web.HashPassword(password)
		if err != nil {
			return err
		}
		s, err := a.open(*db)
		if err != nil {
			return err
		}
		defer s.Close()
		if err := s.CreateUser(name, hash, role); err != nil {
			return err
		}
		if err := s.Audit("command line", "set user "+name+" as "+role); err != nil {
			return err
		}
		fmt.Fprintf(a.out, "%s can sign in as %s\n", name, role)
		return nil
	}
	return cmd
}
