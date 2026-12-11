package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"bluegate/internal/behavior"
	"bluegate/internal/concurrency"
	"bluegate/internal/countermeasure"
	"bluegate/internal/dashboard"
	"bluegate/internal/demoapp"
	"bluegate/internal/discovery"
	"bluegate/internal/gateway"
	"bluegate/internal/notifier"
	"bluegate/internal/redblue"
	"bluegate/internal/state"
	"bluegate/internal/trajectory"
	"bluegate/internal/tripwire"
	"bluegate/internal/types"
	"bluegate/internal/vpatch"
)

func main() {
	var (
		listenAddr  = flag.String("listen", ":8080", "透传防御网关监听地址 (支持直串反向代理与 Nginx Sidecar 旁路接入)")
		adminAddr   = flag.String("admin", "127.0.0.1:9090", "可视化安全运营控制台监听地址")
		adminToken  = flag.String("admin-token", os.Getenv("BLUEGATE_ADMIN_TOKEN"), "管理控制台访问令牌")
		disposition = flag.String("disposition", "block", "捕获 AI 攻击后的默认处置策略: block | counter")
		upstreamURL = flag.String("upstream", "", "真实后端 Web 业务地址 (留空自动拉起模拟业务 :8081)")
		stagingURL  = flag.String("staging", "", "离线红蓝对抗使用的克隆/测试环境地址 (留空自动拉起克隆靶场 :8082)")
		dataDir     = flag.String("data-dir", "./data", "全状态落盘持久化目录")
		demoProd    = flag.String("demo-prod-addr", "127.0.0.1:8081", "内置模拟生产业务监听地址")
		demoStage   = flag.String("demo-staging-addr", "127.0.0.1:8082", "内置离线克隆靶场监听地址")
		seedTraffic = flag.Bool("seed-normal", true, "启动内置模拟环境时自动预热正常客户流量样本")
	)
	flag.Parse()

	var servers []*http.Server

	actualUpstream := *upstreamURL
	if actualUpstream == "" {
		actualUpstream = "http://" + *demoProd
		prodSrv := &http.Server{
			Addr:    *demoProd,
			Handler: demoapp.NewHandler("PRODUCTION"),
		}
		servers = append(servers, prodSrv)
		go func() {
			log.Printf("[DemoApp] 内置模拟生产 Web 业务已启动: %s", actualUpstream)
			if err := prodSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("demo prod error: %v", err)
			}
		}()
	}

	actualStaging := *stagingURL
	if actualStaging == "" {
		actualStaging = "http://" + *demoStage
		stageSrv := &http.Server{
			Addr:    *demoStage,
			Handler: demoapp.NewHandler("OFFLINE-STAGING-CLONE"),
		}
		servers = append(servers, stageSrv)
		go func() {
			log.Printf("[DemoApp] 内置离线克隆靶场已启动 (专供离线红蓝对抗): %s", actualStaging)
			if err := stageSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("demo staging error: %v", err)
			}
		}()
	}

	gwPublicURL := normalizeLocalURL(*listenAddr)
	adminPublicURL := normalizeLocalURL(*adminAddr)

	st := state.NewStore(*dataDir)
	if *disposition == "counter" {
		st.SetDispositionMode(types.DispositionCounter)
	}
	inv := discovery.NewInventory()
	for _, sm := range st.GetNormalCorpus() {
		inv.Observe(sm)
	}

	prof := trajectory.NewProfiler()
	notif := notifier.NewNotifierFromEnv()

	// Wire real-time IM webhook notification & trajectory enrichment hooks
	st.SetHooks(
		func(ev types.SecurityEvent) {
			notif.NotifyAsync(ev)
			if ev.Layer == types.LayerBehavior {
				prof.RecordStep(ev.Actor, "IDOR_PROBE", ev.Method, ev.URI, 403, ev.Summary)
			}
		},
		func(hit types.CanaryOOBHit) {
			prof.LinkCanaryOOB(hit)
		},
	)

	twCfg := tripwire.DefaultConfig()
	twCfg.PersistDir = *dataDir
	tw := tripwire.NewEngine(twCfg, st, inv)
	cg := concurrency.NewGuard(concurrency.DefaultConfig(), st)
	sb := countermeasure.NewSandbox(countermeasure.DefaultConfig(gwPublicURL), st)
	bh := behavior.NewEngine(behavior.DefaultConfig(), st, inv)
	vp := vpatch.NewEngine(*dataDir)
	llm := redblue.NewLLMClientFromEnv()
	coord := redblue.NewCoordinator(st, inv, vp, llm)

	gw, err := gateway.NewGateway(gateway.ProxyOptions{
		UpstreamURL: actualUpstream,
		FailOpen:    true,
	}, st, tw, cg, sb, vp, bh)
	if err != nil {
		log.Fatalf("failed to create gateway: %v", err)
	}
	gw.SetTrajectoryRecorder(prof)

	nginxConfPath := filepath.Join(".", "deploy", "nginx-sidecar.conf")
	dash := dashboard.NewServer(gwPublicURL, actualStaging, nginxConfPath, *adminToken, st, inv, tw, bh, vp, coord, prof, notif)

	gwServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
	}
	adminServer := &http.Server{
		Addr:              *adminAddr,
		Handler:           dash.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	servers = append(servers, gwServer, adminServer)

	go func() {
		log.Printf("[BlueGate] 透传主动防御网关已启动: %s -> %s (Fail-Open=ON, 处置模式=%s)", gwPublicURL, actualUpstream, st.GetDispositionMode())
		if err := gwServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("gateway listen error: %v", err)
		}
	}()

	go func() {
		log.Printf("[BlueGate] 可视化安全运营控制台已启动: %s", adminPublicURL)
		if err := adminServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("admin listen error: %v", err)
		}
	}()

	if *upstreamURL == "" && *seedTraffic {
		go func() {
			time.Sleep(250 * time.Millisecond)
			cnt := demoapp.SeedNormalCustomerTraffic(gwPublicURL)
			tw.RotatePolymorphicBaits() // Upgrade polymorphic decoys to match newly discovered real business API prefixes!
			log.Printf("[BlueGate] 已完成正常客户流量预热 (%d 条请求原样透传，已生成业务同源多态蜜标与 0 误报基线)", cnt)
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("[BlueGate] 正在平滑关闭服务...")

	bh.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(ctx)
	}
}

func normalizeLocalURL(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return fmt.Sprintf("http://127.0.0.1%s", addr)
	}
	return "http://" + addr
}
