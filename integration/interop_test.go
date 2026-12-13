package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/app"
)

// sdkHandlers are the SDK's server transports. The bridge runs with the
// default transport, auto, so the SSE handler also covers the fallback: it
// answers 405 to a POST without a session.
var sdkHandlers = map[string]func(*mcp.Server) http.Handler{
	"streamable": func(s *mcp.Server) http.Handler {
		return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	},
	"legacy": func(s *mcp.Server) http.Handler {
		return mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return s }, nil)
	},
}

func TestInteropWithSDKServer(t *testing.T) {
	for name, handler := range sdkHandlers {
		for _, version := range app.TestedProtocolVersions {
			t.Run(name+"/"+version, func(t *testing.T) {
				forEachMode(t, func(t *testing.T, m mode) {
					testInterop(t, m, version, handler)
				})
			})
		}
	}
}

func testInterop(t *testing.T, m mode, version string, handler func(*mcp.Server) http.Handler) {
	object := &jsonschema.Schema{Type: "object"}
	server := mcp.NewServer(&mcp.Implementation{Name: "sdk-server", Version: "9.9.9"}, &mcp.ServerOptions{Instructions: "sdk instructions"})
	cancelled := make(chan struct{})
	server.AddTool(&mcp.Tool{Name: "echo", InputSchema: object}, func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(r.Params.Arguments)}}}, nil
	})
	server.AddTool(&mcp.Tool{Name: "slow", InputSchema: object}, func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if err := r.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{ProgressToken: r.Params.GetProgressToken(), Progress: 1}); err != nil {
			return nil, err
		}
		<-ctx.Done()
		close(cancelled)
		return nil, ctx.Err()
	})
	server.AddTool(&mcp.Tool{Name: "ask", InputSchema: object}, func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		res, err := r.Session.Elicit(ctx, &mcp.ElicitParams{Message: "name?", RequestedSchema: &jsonschema.Schema{Type: "object", Properties: map[string]*jsonschema.Schema{"name": {Type: "string"}}}})
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: res.Action + ":" + res.Content["name"].(string)}}}, nil
	})

	getOpened := make(chan struct{}, 1)
	ts := mockmcp.StartTLS(t, &sdkProxy{handler: handler(server), getOpened: getOpened}, mockmcp.TLSOptions{})
	h := startBridge(t, m, ts.URL)
	res := h.initialize(version)
	var init struct {
		ProtocolVersion string `json:"protocolVersion"`
		Instructions    string `json:"instructions"`
		ServerInfo      struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	json.Unmarshal(res.Result, &init)
	if init.ProtocolVersion != version || init.Instructions != "sdk instructions" || init.ServerInfo.Name != "sdk-server" {
		t.Errorf("initialize = %s", res.Result)
	}

	if res := h.call(1, "tools/list", nil); !strings.Contains(string(res.Result), `"name":"slow"`) {
		t.Errorf("tools/list = %s %v", res.Result, res.Error)
	}
	if res := h.call(2, "tools/call", map[string]any{"name": "echo", "arguments": map[string]any{"k": "v"}}); !strings.Contains(string(res.Result), `{\"k\":\"v\"}`) {
		t.Errorf("echo = %s %v", res.Result, res.Error)
	}

	h.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ask"}}`)
	elicit := h.request("elicitation/create")
	h.sendMsg(&jsonrpc.Response{ID: elicit.ID, Result: json.RawMessage(`{"action":"accept","content":{"name":"Taro"}}`)})
	if res := h.response(3); !strings.Contains(string(res.Result), "accept:Taro") {
		t.Errorf("ask = %s %v", res.Result, res.Error)
	}

	h.send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"slow","_meta":{"progressToken":"p4"}}}`)
	h.request("notifications/progress")
	h.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":4}}`)
	within(t, "remote cancellation", cancelled)

	within(t, "standalone GET", getOpened)
	server.AddTool(&mcp.Tool{Name: "added", InputSchema: object}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	})
	h.request("notifications/tools/list_changed")
}

type sdkProxy struct {
	handler   http.Handler
	getOpened chan struct{}
}

func (p *sdkProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		select {
		case p.getOpened <- struct{}{}:
		default:
		}
	}
	p.handler.ServeHTTP(w, r)
}
