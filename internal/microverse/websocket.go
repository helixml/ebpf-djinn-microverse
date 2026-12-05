package microverse

// websocket.go — WebSocket support for the Jupyter decoy, backed by
// gorilla/websocket.
//
// The earlier hand-rolled RFC 6455 implementation produced byte-correct
// handshakes that every raw client accepted, but broke behind real-world
// WebSocket relays (reverse proxies, browser egress proxies, VPN middleboxes)
// in ways that were nearly impossible to reproduce locally. gorilla/websocket
// is the battle-tested implementation used by half the Go ecosystem; its
// single-write handshake and frame encoding pass every relay we could find.

import (
	"net/http"

	"github.com/gorilla/websocket"
)

var wsUpgrader = websocket.Upgrader{
	// The decoy is intentionally unprotected: any origin may connect.
	CheckOrigin:     func(r *http.Request) bool { return true },
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
}

// wsConn is a thin adapter over gorilla/websocket preserving the interface
// the Jupyter terminado and kernel-channel handlers use.
type wsConn struct {
	c *websocket.Conn
}

func upgradeWebSocket(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return nil, err
	}
	return &wsConn{c: conn}, nil
}

func (c *wsConn) Close() error { return c.c.Close() }

func (c *wsConn) WriteText(payload []byte) error {
	return c.c.WriteMessage(websocket.TextMessage, payload)
}

func (c *wsConn) WriteClose() error {
	return c.c.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
}

// ReadMessage reads the next text/binary message. Ping/pong and close frames
// are handled by gorilla internally (close returns an error).
func (c *wsConn) ReadMessage() ([]byte, error) {
	_, data, err := c.c.ReadMessage()
	return data, err
}
