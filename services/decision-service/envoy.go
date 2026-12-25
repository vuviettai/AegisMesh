package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
)

// extAuthz implements envoy.service.auth.v3.Authorization.
//
// The check always returns OK quickly. For a blocked request it adds
// x-aegis-action + x-aegis-request-id; Envoy re-evaluates routes
// (clear_route_cache) and sends the request to the /respond cluster. For an
// allowed request it strips any client-supplied x-aegis-action.
type extAuthz struct {
	authv3.UnimplementedAuthorizationServer
	s *Service
}

func hv(k, v string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: k, Value: v},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD}
}

func (x *extAuthz) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	s := x.s
	if !s.eng.Ready() {
		// No policy yet: fail mode is decided by Envoy's failure_mode_allow per route.
		return nil, io.ErrUnexpectedEOF
	}
	attr := req.GetAttributes()
	hr := attr.GetRequest().GetHttp()
	h := http.Header{}
	for k, v := range hr.GetHeaders() {
		if strings.HasPrefix(k, ":") {
			continue
		}
		h.Set(k, v)
	}
	path, query, _ := strings.Cut(hr.GetPath(), "?")
	remote := ""
	if sa := attr.GetSource().GetAddress().GetSocketAddress(); sa != nil {
		remote = net.JoinHostPort(sa.GetAddress(), strconv.Itoa(int(sa.GetPortValue())))
	}
	body := hr.GetRawBody()
	if len(body) == 0 && hr.GetBody() != "" {
		body = []byte(hr.GetBody())
	}
	app := s.appFor(hr.GetHost(), h.Get("x-aegis-app"))
	proto := hr.GetProtocol()
	if proto == "" {
		proto = "HTTP/1.1"
	}
	pd, id := s.check(app, hr.GetMethod(), path, query, proto, hr.GetHost(), remote, h, body)
	ok := &authv3.OkHttpResponse{
		Headers:         []*corev3.HeaderValueOption{hv(HdrRequestID, id)},
		HeadersToRemove: []string{"x-aegis-lab-label", "x-aegis-agent-key"},
	}
	if pd.action != "" {
		ok.Headers = append(ok.Headers, hv(HdrAction, pd.action))
	} else {
		ok.HeadersToRemove = append(ok.HeadersToRemove, HdrAction)
	}
	return &authv3.CheckResponse{
		Status:       &status.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: ok},
	}, nil
}

// als implements envoy.service.accesslog.v3.AccessLogService to emit
// AccessEvents after the response. Configure the HTTP gRPC access log with
// additional_request_headers_to_log: [x-aegis-request-id].
type als struct {
	accesslogv3.UnimplementedAccessLogServiceServer
	s *Service
}

func (a *als) StreamAccessLogs(stream accesslogv3.AccessLogService_StreamAccessLogsServer) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			if err == io.EOF {
				return stream.SendAndClose(&accesslogv3.StreamAccessLogsResponse{})
			}
			return err
		}
		for _, e := range msg.GetHttpLogs().GetLogEntry() {
			id := e.GetRequest().GetRequestHeaders()[HdrRequestID]
			code := int(e.GetResponse().GetResponseCode().GetValue())
			bytes := int64(e.GetResponse().GetResponseBodyBytes())
			var up float64
			if c := e.GetCommonProperties(); c != nil && c.GetTimeToLastUpstreamRxByte() != nil {
				up = float64(c.GetTimeToLastUpstreamRxByte().AsDuration().Microseconds()) / 1000
			}
			a.s.accessLog(id, code, bytes, up)
		}
	}
}
