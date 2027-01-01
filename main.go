package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/decisions"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/dynamiccapture"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/info"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/metrics"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/utils"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/web"
	plugin "github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
	csbouncer "github.com/crowdsecurity/go-cs-bouncer"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
)

func startBouncer(g *errgroup.Group, ctx context.Context, pluginConfig *config.PluginConfig, logger *logrus.Logger, decisionCache *decisions.Cache, metricsHandler *metrics.MetricsHandler) {

	// Initialize the CrowdSec stream bouncer. It keeps the decision cache local
	// and only requests deltas from LAPI at the configured interval.
	bouncer := &csbouncer.StreamBouncer{
		APIKey:              pluginConfig.APIKey,
		APIUrl:              pluginConfig.AgentUrl,
		UserAgent:           info.BOUNCER_USER_AGENT,
		TickerInterval:      pluginConfig.StreamUpdateFrequency,
		Scopes:              []string{"ip", "range"},
		RetryInitialConnect: true,
	}
	if err := bouncer.Init(); err != nil {
		logger.Fatalf("unable to initialize bouncer: %v", err)
	}

	g.Go(func() error {
		if err := bouncer.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
		return nil
	})

	g.Go(func() error {
		for {
			select {
			case <-ctx.Done():
				return nil
			case update, ok := <-bouncer.Stream:
				if !ok {
					return nil
				}
				decisionCache.Apply(update)
			}
		}
	})

	// initialize and start a metrics provider
	metricsProvider, err := csbouncer.NewMetricsProvider(
		bouncer.APIClient,
		info.BOUNCER_TYPE,
		metricsHandler.MetricsUpdater,
		logger,
	)
	if err != nil {
		logger.Fatalf("unable to initialize metrics provider: %v", err)
		panic(err)
	}

	g.Go(func() error {
		return metricsProvider.Run(ctx)
	})
}

func main() {
	// Serve the plugin introspect
	// This will print the plugin introspect and exit if the -introspect flag is provided
	pluginIntoSpect := &plugin.IntroSpect{
		ID:            info.PLUGIN_ID,
		Name:          info.PLUGIN_NAME,
		Author:        info.PLUGIN_AUTHOR,
		AuthorContact: info.PLUGIN_AUTHOR_CONTACT,
		Description:   info.PLUGIN_DESCRIPTION,
		URL:           info.PLUGIN_URL,
		Type:          plugin.PluginType_Router,
		VersionMajor:  info.VERSION_MAJOR,
		VersionMinor:  info.VERSION_MINOR,
		VersionPatch:  info.VERSION_PATCH,

		DynamicCaptureSniff:   info.DYNAMIC_CAPTURE_SNIFF,
		DynamicCaptureIngress: info.DYNAMIC_CAPTURE_INGRESS,

		UIPath: info.UI_PATH,
	}
	runtimeCfg, err := plugin.ServeAndRecvSpec(pluginIntoSpect)
	if err != nil {
		//Terminate or enter standalone mode here
		panic(err)
	}

	// load the configuration
	pluginConfig := &config.PluginConfig{}
	if err := pluginConfig.LoadConfig(); err != nil {
		if errors.Is(err, config.ErrConfigCreated) {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return
		}
		fmt.Fprintf(os.Stderr, "Error loading configuration: %v\n", err)
		panic(err)
	}

	// initialize the logger
	logger := logrus.StandardLogger()
	logger.Level = pluginConfig.LogLevel

	missingFields := pluginConfig.MissingRequiredFields()
	onboardingMode := len(missingFields) > 0
	configStatus := web.ConfigStatusResponse{
		Onboarding:      onboardingMode,
		BlockingEnabled: !onboardingMode,
	}
	if onboardingMode {
		configStatus.MissingFields = missingFields
		configStatus.Message = fmt.Sprintf(
			"Bouncer onboarding mode: update %s in %s, then restart the plugin. If your hosts are behind a proxy like Cloudflare, make sure to configure trusted proxies in Zoraxy accordingly.",
			strings.Join(missingFields, ", "),
			info.CONFIGURATION_FILE,
		)
		logger.Warn(configStatus.Message)
	}

	if !utils.CheckZoraxyVersion(runtimeCfg.RuntimeConst.ZoraxyVersion) {
		logger.Errorf("Zoraxy version %q is unsupported or unrecognized; plugin requires 3.3.5 or higher. Requests without a valid client_ip will be blocked as a precaution against GHSA-qqvm-p53g-mgxx", runtimeCfg.RuntimeConst.ZoraxyVersion)
		// TODO: also display a warning in the web UI like the onboarding message does for missing fields
	}

	// initialize the path router
	pathRouter := plugin.NewPathRouter()
	pathRouter.SetDebugPrintMode(pluginConfig.LogLevel >= logrus.DebugLevel)

	// errGroup and context for plugin goroutines
	g, ctx := errgroup.WithContext(context.Background())
	decisionCache := decisions.NewCache()

	// initialize metrics and register custom and CrowdSec metrics
	metricsHandler := metrics.NewMetricsHandler(logger)
	metrics.Map.MustRegisterAll()
	prometheus.MustRegister(csbouncer.TotalLAPICalls, csbouncer.TotalLAPIError)

	if !onboardingMode {
		startBouncer(g, ctx, pluginConfig, logger, decisionCache, metricsHandler)
	}

	/*
		Dynamic Captures

		If there is not a decision matching the requests IP, we will skip the request so
		that it can be handled by the next plugin or Zoraxy itself.
		If there is a decision for the request IP, we will accept the request and handle it in the dynamic capture handler.
		We will also print the request information to the console for debugging purposes.
	*/
	pathRouter.RegisterDynamicSniffHandler("/d_sniff", http.DefaultServeMux, func(dsfr *plugin.DynamicSniffForwardRequest) plugin.SniffResult {
		return dynamiccapture.SniffHandler(logger, metricsHandler, dsfr, decisionCache)
	})
	pathRouter.RegisterDynamicCaptureHandle(info.DYNAMIC_CAPTURE_INGRESS, http.DefaultServeMux, func(w http.ResponseWriter, r *http.Request) {
		dynamiccapture.CaptureHandler(logger, w, r)
	})

	web.InitWebServer(logger, g, ctx, runtimeCfg.Port, configStatus)

	// Handle signals
	utils.StartSignalHandler(logger, g, ctx)

	// wait for the goroutines to finish
	if err := g.Wait(); err != nil && !(errors.Is(err, utils.SignalTermError) || errors.Is(err, utils.SignalIntError)) {
		fmt.Printf("Process terminated with error of type %T: %v\n", err, err)
		logrus.Fatalf("process terminated with error: %v", err)
	} else {
		logrus.Info("process terminated gracefully")
	}
}
