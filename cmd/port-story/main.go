package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	portstory "github.com/darksasa1-eng/port-story"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
)

func run(args []string, out, diagnostic io.Writer) error {
	flags := flag.NewFlagSet("port-story", flag.ContinueOnError)
	flags.SetOutput(diagnostic)
	asJSON := flags.Bool("json", false, "emit JSON (JSONL in watch mode)")
	watch := flags.Duration("watch", 0, "refresh interval, at least 100ms")
	version := flags.Bool("version", false, "print version")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *version {
		fmt.Fprintln(out, "port-story 0.1.0")
		return nil
	}
	if flags.NArg() != 1 {
		return errors.New("usage: port-story [-json] [-watch 1s] PORT")
	}
	number, err := strconv.ParseUint(flags.Arg(0), 10, 16)
	if err != nil || number == 0 {
		return errors.New("port must be an integer from 1 through 65535")
	}
	if *watch < 0 {
		return errors.New("watch interval cannot be negative")
	}
	emit := func(report portstory.Report) error {
		if *asJSON {
			return json.NewEncoder(out).Encode(report)
		}
		fmt.Fprintf(out, "Port %d / current namespace\n", report.Port)
		if len(report.Sockets) == 0 {
			fmt.Fprintln(out, "No matching TCP listeners or bound UDP sockets visible.")
		}
		for _, socket := range report.Sockets {
			fmt.Fprintf(out, "%s %s (%s, uid=%d)\n", socket.Protocol, net.JoinHostPort(socket.Address, strconv.Itoa(int(socket.Port))), socket.State, socket.UID)
			for _, owner := range socket.Owners {
				fmt.Fprintf(out, "  pid=%d name=%s exe=%s\n", owner.PID, strconv.Quote(owner.Name), strconv.Quote(owner.Executable))
				for index, parent := range owner.Parents {
					fmt.Fprintf(out, "  %s<- pid=%d %s\n", strings.Repeat("  ", index), parent.PID, strconv.Quote(parent.Name))
				}
				if owner.ParentChainTruncated {
					fmt.Fprintln(out, "    parent chain incomplete")
				}
			}
		}
		for _, warning := range report.Warnings {
			fmt.Fprintln(out, "warning:", warning)
		}
		return nil
	}
	if *watch > 0 {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return portstory.Watch(uint16(number), portstory.Options{}, *watch, ctx.Done(), emit)
	}
	report, err := portstory.Inspect(uint16(number), portstory.Options{})
	if err != nil {
		return err
	}
	return emit(report)
}
func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "port-story:", err)
		os.Exit(1)
	}
}
