package notifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"bluegate/internal/types"
)

// Config holds real-time webhook push settings (supports Feishu, DingTalk, WeCom, and generic SIEM JSON webhooks).
type Config struct {
	WebhookURL string `json:"webhook_url"`
	Enabled    bool   `json:"enabled"`
}

// Notifier delivers non-blocking real-time security alerts with per-actor cooldown deduplication.
type Notifier struct {
	mu       sync.RWMutex
	cfg      Config
	cooldown map[string]time.Time
	queue    chan types.SecurityEvent
	client   *http.Client

	SentCount   atomic.Int64
	FailedCount atomic.Int64
}

func NewNotifierFromEnv() *Notifier {
	u := strings.TrimSpace(os.Getenv("BLUEGATE_ALERT_WEBHOOK"))
	n := &Notifier{
		cfg: Config{
			WebhookURL: u,
			Enabled:    u != "",
		},
		cooldown: make(map[string]time.Time),
		queue:    make(chan types.SecurityEvent, 256),
		client:   &http.Client{Timeout: 5 * time.Second},
	}
	go n.worker()
	return n
}

func (n *Notifier) SetHTTPClient(hc *http.Client) {
	if hc != nil {
		n.mu.Lock()
		n.client = hc
		n.mu.Unlock()
	}
}

func (n *Notifier) UpdateConfig(cfg Config) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cfg.WebhookURL = strings.TrimSpace(cfg.WebhookURL)
	n.cfg.Enabled = cfg.Enabled && n.cfg.WebhookURL != ""
}

func (n *Notifier) GetConfig() map[string]any {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return map[string]any{
		"webhook_url":  n.cfg.WebhookURL,
		"enabled":      n.cfg.Enabled,
		"platform":     detectPlatform(n.cfg.WebhookURL),
		"sent_count":   n.SentCount.Load(),
		"failed_count": n.FailedCount.Load(),
	}
}

// NotifyAsync queues high-severity security events without blocking gateway traffic.
func (n *Notifier) NotifyAsync(ev types.SecurityEvent) {
	if ev.Severity != "CRITICAL" && ev.Severity != "HIGH" {
		return
	}
	n.mu.RLock()
	enabled := n.cfg.Enabled && n.cfg.WebhookURL != ""
	n.mu.RUnlock()
	if !enabled {
		return
	}

	// Cooldown deduplication: max 1 alert per (ActorID + Layer) every 60s, except OOB real-IP captures which ALWAYS push immediately!
	if ev.Layer != types.LayerCanaryOOB {
		dedupKey := ev.Actor.ActorID + "|" + string(ev.Layer)
		now := time.Now()
		n.mu.Lock()
		if last, ok := n.cooldown[dedupKey]; ok && now.Sub(last) < 60*time.Second {
			n.mu.Unlock()
			return
		}
		n.cooldown[dedupKey] = now
		n.mu.Unlock()
	}

	select {
	case n.queue <- ev:
	default:
	}
}

// SendTest synchronously sends a test alert card to verify webhook connectivity from the admin console.
func (n *Notifier) SendTest() error {
	testEv := types.SecurityEvent{
		Timestamp: time.Now(),
		Layer:     types.LayerCanaryOOB,
		Severity:  "CRITICAL",
		Action:    "TEST_ALERT",
		Actor: types.ActorIdentity{
			ActorID:  "tok_test_probe",
			ClientIP: "198.51.100.88",
		},
		Method:   "GET",
		URI:      "/_canary_oob/test/sync-verify",
		Summary:  "BlueGate 实时安全告警通道连通性测试成功",
		Evidence: "三道防线与蜜标反追踪通知链路已就绪",
	}
	return n.deliver(testEv)
}

func (n *Notifier) worker() {
	for ev := range n.queue {
		if err := n.deliver(ev); err != nil {
			n.FailedCount.Add(1)
		} else {
			n.SentCount.Add(1)
		}
	}
}

func (n *Notifier) deliver(ev types.SecurityEvent) error {
	n.mu.RLock()
	targetURL := n.cfg.WebhookURL
	hc := n.client
	n.mu.RUnlock()

	if targetURL == "" {
		return fmt.Errorf("webhook_url 未配置")
	}

	platform := detectPlatform(targetURL)
	markdownText := fmt.Sprintf(
		"### 🛡️ BlueGate 主动防御告警 [%s]\n- **防线层级**: `%s`\n- **处置动作**: `%s`\n- **攻击会话**: `%s` (源 IP: `%s`)\n- **请求路径**: `%s %s`\n- **告警摘要**: %s\n- **取证详情**: %s\n- **触发时间**: %s",
		ev.Severity, ev.Layer, ev.Action, ev.Actor.ActorID, ev.Actor.ClientIP,
		ev.Method, ev.URI, ev.Summary, ev.Evidence, ev.Timestamp.Format(time.RFC3339),
	)

	var bodyObj any
	switch platform {
	case "feishu":
		bodyObj = map[string]any{
			"msg_type": "interactive",
			"card": map[string]any{
				"header": map[string]any{
					"title":    map[string]string{"tag": "plain_text", "content": "BlueGate AI 攻击实时拦截与溯源告警"},
					"template": "red",
				},
				"elements": []map[string]any{
					{"tag": "markdown", "content": markdownText},
				},
			},
		}
	case "dingtalk":
		bodyObj = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"title": "BlueGate 安全告警",
				"text":  markdownText,
			},
		}
	case "wecom":
		bodyObj = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"content": markdownText,
			},
		}
	default:
		bodyObj = map[string]any{
			"source":   "BlueGate",
			"platform": "generic_webhook",
			"markdown": markdownText,
			"event":    ev,
		}
	}

	raw, _ := json.Marshal(bodyObj)
	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func detectPlatform(u string) string {
	lu := strings.ToLower(u)
	switch {
	case strings.Contains(lu, "feishu.cn") || strings.Contains(lu, "larksuite.com"):
		return "feishu"
	case strings.Contains(lu, "dingtalk.com"):
		return "dingtalk"
	case strings.Contains(lu, "weixin.qq.com"):
		return "wecom"
	case u == "":
		return "unconfigured"
	default:
		return "generic_json"
	}
}
