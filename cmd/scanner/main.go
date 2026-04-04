package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"phpipam-scan-agent/internal/config"
	"phpipam-scan-agent/internal/runner"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var configPath string
	var printVersion bool

	flag.StringVar(&configPath, "config", "scanner.yaml", "path to scanner YAML config")
	flag.BoolVar(&printVersion, "version", false, "print version and exit")
	flag.Parse()

	if printVersion {
		fmt.Println(version)
		return nil
	}

	modes, err := parseModes(flag.Args())
	if err != nil {
		return err
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	log.Printf("starting phpipam-scan-agent version=%s modes=%s interval=%s server=%s app_id=%s", version, joinModes(modes), cfg.Interval, cfg.ServerURL, cfg.API.AppID)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("starting scan cycle")
	if err := runModes(ctx, cfg, modes); err != nil {
		return err
	}
	log.Printf("scan cycle completed; waiting %s until next cycle", cfg.Interval)

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("shutdown signal received; exiting")
			return nil
		case <-ticker.C:
			log.Printf("starting scan cycle")
			if err := runModes(ctx, cfg, modes); err != nil {
				return err
			}
			log.Printf("scan cycle completed; waiting %s until next cycle", cfg.Interval)
		}
	}
}

func parseModes(args []string) ([]runner.Mode, error) {
	if len(args) == 0 {
		return []runner.Mode{runner.ModeUpdate, runner.ModeDiscover}, nil
	}

	seen := map[runner.Mode]struct{}{}
	modes := make([]runner.Mode, 0, len(args))
	for _, arg := range args {
		for _, part := range strings.Split(arg, ",") {
			mode := runner.Mode(strings.TrimSpace(part))
			if mode == "" {
				continue
			}
			if err := mode.Validate(); err != nil {
				return nil, fmt.Errorf("invalid mode %q; valid modes are update and discover", part)
			}
			if _, ok := seen[mode]; ok {
				continue
			}
			seen[mode] = struct{}{}
			modes = append(modes, mode)
		}
	}
	if len(modes) == 0 {
		return nil, fmt.Errorf("no valid modes provided; valid modes are update and discover")
	}
	return modes, nil
}

func runModes(ctx context.Context, cfg config.Config, modes []runner.Mode) error {
	for _, mode := range modes {
		log.Printf("mode %s started", mode)
		scanner, err := runner.New(cfg)
		if err != nil {
			return err
		}
		if err := scanner.Run(ctx, mode); err != nil {
			return err
		}
		log.Printf("mode %s finished", mode)
	}
	return nil
}

func joinModes(modes []runner.Mode) string {
	parts := make([]string, 0, len(modes))
	for _, mode := range modes {
		parts = append(parts, string(mode))
	}
	return strings.Join(parts, ",")
}
