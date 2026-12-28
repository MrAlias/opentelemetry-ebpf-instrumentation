// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/httpstream"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"
)

const remoteErrorWait = time.Second

// podDialer reaches pod ports through the Kubernetes API, like kubectl port-forward,
// so a port that only listens on the pod's loopback interface stays private to the
// people that the cluster's access rules allow in.
type podDialer struct {
	config *rest.Config
	client kubernetes.Interface
}

func (d *podDialer) dial(ctx context.Context, namespace, pod string, port int) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	// Buffered, because the stream dialers cannot be canceled.
	done := make(chan result, 1)
	go func() {
		conn, err := d.open(namespace, pod, port)
		if err == nil && ctx.Err() != nil {
			_ = conn.Close()
		}
		done <- result{conn, err}
	}()
	select {
	case r := <-done:
		return r.conn, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (d *podDialer) open(namespace, pod string, port int) (net.Conn, error) {
	dialer, err := d.streamDialer(namespace, pod)
	if err != nil {
		return nil, err
	}
	connection, _, err := dialer.Dial(portforward.PortForwardProtocolV1Name)
	if err != nil {
		return nil, fmt.Errorf("forwarding to pod %s/%s: %w", namespace, pod, err)
	}
	conn, err := openPort(connection, port)
	if err != nil {
		_ = connection.Close()
		return nil, err
	}
	return conn, nil
}

func (d *podDialer) streamDialer(namespace, pod string) (httpstream.Dialer, error) {
	target := d.client.CoreV1().RESTClient().Post().
		Resource("pods").Namespace(namespace).Name(pod).SubResource("portforward").URL()
	transport, upgrader, err := spdy.RoundTripperFor(d.config)
	if err != nil {
		return nil, err
	}
	fallback := spdy.NewDialer(upgrader, &http.Client{Transport: transport}, http.MethodPost, target)
	primary, err := portforward.NewSPDYOverWebsocketDialer(target, d.config)
	if err != nil {
		return nil, err
	}
	return portforward.NewFallbackDialer(primary, fallback, func(err error) bool {
		return httpstream.IsUpgradeFailure(err) || httpstream.IsHTTPSProxyError(err)
	}), nil
}

func openPort(connection httpstream.Connection, port int) (*podConn, error) {
	headers := http.Header{}
	headers.Set(corev1.StreamType, corev1.StreamTypeError)
	headers.Set(corev1.PortHeader, strconv.Itoa(port))
	headers.Set(corev1.PortForwardRequestIDHeader, "0")
	errorStream, err := connection.CreateStream(headers)
	if err != nil {
		return nil, err
	}
	_ = errorStream.Close() // closes only the direction this side never writes to
	remoteError := make(chan string, 1)
	go func() {
		message, _ := io.ReadAll(errorStream)
		remoteError <- string(message)
	}()

	headers.Set(corev1.StreamType, corev1.StreamTypeData)
	data, err := connection.CreateStream(headers)
	if err != nil {
		return nil, err
	}
	return &podConn{Stream: data, connection: connection, remoteError: remoteError}, nil
}

// podConn adapts a forwarded port to the parts of net.Conn that http.Transport uses.
type podConn struct {
	httpstream.Stream
	connection  httpstream.Connection
	remoteError <-chan string
}

func (c *podConn) Read(buffer []byte) (int, error) {
	n, err := c.Stream.Read(buffer)
	if n != 0 || !errors.Is(err, io.EOF) {
		return n, err
	}
	// A refused connection looks like a normal end of the data stream.
	select {
	case message := <-c.remoteError:
		if message != "" {
			return 0, errors.New(message)
		}
	case <-time.After(remoteErrorWait):
	}
	return 0, io.EOF
}

func (c *podConn) Close() error { return c.connection.Close() }

type podAddr struct{}

func (podAddr) Network() string { return "pod" }
func (podAddr) String() string  { return "pod" }

func (*podConn) LocalAddr() net.Addr  { return podAddr{} }
func (*podConn) RemoteAddr() net.Addr { return podAddr{} }

// Deadlines are left to http.Client, which closes the connection on a timeout.
func (*podConn) SetDeadline(time.Time) error      { return nil }
func (*podConn) SetReadDeadline(time.Time) error  { return nil }
func (*podConn) SetWriteDeadline(time.Time) error { return nil }
