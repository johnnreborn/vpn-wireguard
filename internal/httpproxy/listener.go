package httpproxy

import (
	"net"
	"sync"
)

// onceListener 는 이미 수락된 net.Conn 하나를 net.Listener 인터페이스에 맞춰서
// *http.Server 가 처리할 수 있게 합니다(그러면 *http.Server 가 그 연결 하나에서
// HTTP/1.1 keep-alive 요청을 처리합니다). Accept 는 conn 을 한 번 반환하고, 두 번째
// Accept 는 연결이 닫힐 때까지 블록된 뒤 오류를 반환해서 Serve 가 깔끔하게
// 풀리도록 합니다.
type onceListener struct {
	conn net.Conn
	done chan struct{}
	once sync.Once
	used bool
	mu   sync.Mutex
}

func newOnceListener(c net.Conn) *onceListener {
	return &onceListener{conn: c, done: make(chan struct{})}
}

func (l *onceListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.used {
		l.used = true
		l.mu.Unlock()
		return &notifyConn{Conn: l.conn, l: l}, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, net.ErrClosed
}

func (l *onceListener) Close() error {
	l.signal()
	return nil
}

func (l *onceListener) signal() { l.once.Do(func() { close(l.done) }) }

func (l *onceListener) Addr() net.Addr { return l.conn.LocalAddr() }

// notifyConn 은 처리 중이던 연결이 닫히면 리스너에 알립니다.
type notifyConn struct {
	net.Conn
	l *onceListener
}

func (c *notifyConn) Close() error {
	err := c.Conn.Close()
	c.l.signal()
	return err
}

// NetConn 은 감싼 연결을 반환합니다(transparent.Bind 가 가로챈 연결을 찾는 데 씁니다).
func (c *notifyConn) NetConn() net.Conn { return c.Conn }

// CloseWrite 는 half-close 를 전달합니다. 그래서 하이재킹된 연결도 반대 방향이
// 비워지는 동안 클라이언트에게 EOF 를 알릴 수 있습니다.
func (c *notifyConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
