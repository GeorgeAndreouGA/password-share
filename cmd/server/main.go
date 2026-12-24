// Command server runs the one-time secret link service.
//
// "server healthcheck" probes a running instance and is used by Docker, since
// the image contains no shell or HTTP client.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/GeorgeAndreouGA/password-share/internal/store"
	webapp "github.com/GeorgeAndreouGA/password-share/internal/web"
	"github.com/GeorgeAndreouGA/password-share/web"
)

type config struct {
	listen     string
	basePath   string
	dataDir    string
	appName    string
	maxSecrets int
	trustProxy bool
	createRate int
	accessRate int
}

var segment = regexp.MustCompile(`^[A-Za-z0-9_~-][A-Za-z0-9._~-]*$`)

// normalizeBasePath turns "", "/", "example" and "/example/" into the form the
// router wants: empty, or a leading slash and no trailing one.
func normalizeBasePath(p string) (string, error) {
	p = strings.Trim(p, "/")
	if p == "" {
		return "", nil
	}
	for _, s := range strings.Split(p, "/") {
		if !segment.MatchString(s) {
			return "", fmt.Errorf("invalid BASE_PATH segment %q", s)
		}
	}
	return "/" + p, nil
}

func loadConfig(env func(string) string) (config, error) {
	str := func(key, def string) string {
		if v := env(key); v != "" {
			return v
		}
		return def
	}
	var errs []error
	num := func(key string, def int) int {
		n, err := strconv.Atoi(str(key, strconv.Itoa(def)))
		if err != nil || n < 1 {
			errs = append(errs, fmt.Errorf("%s must be a positive whole number", key))
		}
		return n
	}
	c := config{
		listen:     str("LISTEN_ADDR", ":8080"),
		dataDir:    str("DATA_DIR", "/data"),
		appName:    str("APP_NAME", "Sealed"),
		maxSecrets: num("MAX_SECRETS", 5000),
		createRate: num("CREATE_PER_MINUTE", 10),
		accessRate: num("ACCESS_PER_MINUTE", 30),
	}
	var err error
	if c.basePath, err = normalizeBasePath(env("BASE_PATH")); err != nil {
		errs = append(errs, err)
	}
	if c.trustProxy, err = strconv.ParseBool(str("TRUST_PROXY", "false")); err != nil {
		errs = append(errs, errors.New("TRUST_PROXY must be true or false"))
	}
	return c, errors.Join(errs...)
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(2)
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(cfg.listen))
	}
	if err := run(cfg, logger); err != nil {
		logger.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func run(cfg config, logger *slog.Logger) error {
	syscall.Umask(0o077) // nothing this process creates is group or world readable

	st, err := store.Open(cfg.dataDir, cfg.maxSecrets, time.Now)
	if err != nil {
		return err
	}
	handler, err := webapp.New(web.Files, webapp.Options{
		Store: st, Logger: logger, BasePath: cfg.basePath, AppName: cfg.appName,
		TrustProxy: cfg.trustProxy, CreateRate: cfg.createRate, AccessRate: cfg.accessRate,
	})
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			n, err := st.Sweep()
			if err != nil {
				logger.Error("sweep failed", "error", err)
			}
			if n > 0 {
				logger.Info("expired secrets deleted", "count", n)
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()

	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	logger.Info("listening", "addr", cfg.listen, "basePath", cfg.basePath+"/")

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

func healthcheck(listen string) int {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 1
	}
	client := &http.Client{Timeout: 2 * time.Second}
	res, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
