package tunnel

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultPoolSize = 4
	MaxPoolIdleAge  = 30 * time.Second
)

type WarmConn struct {
	Conn      *WSConn
	ServerIP  string
	ProxyIP   string
	CreatedAt time.Time
}

type WSPool struct {
	dialFn       func(ctx context.Context) (*WarmConn, error)
	targetSize   int
	keepaliveSec int
	reconnDelay  time.Duration

	readyCh  chan *WarmConn
	refillCh chan struct{}
	inFlight atomic.Int32

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	onceReady sync.Once
	onReady   func(serverIP, proxyIP string)
	onError   func(err error)
}

func NewWSPool(
	parentCtx context.Context,
	targetSize int,
	keepaliveSec int,
	reconnDelay time.Duration,
	dialFn func(ctx context.Context) (*WarmConn, error),
	onReady func(serverIP, proxyIP string),
	onError func(err error),
) *WSPool {
	if targetSize < 3 {
		targetSize = DefaultPoolSize
	}
	if keepaliveSec <= 0 {
		keepaliveSec = 5
	}
	if reconnDelay <= 0 {
		reconnDelay = 3 * time.Second
	}

	ctx, cancel := context.WithCancel(parentCtx)
	p := &WSPool{
		dialFn:       dialFn,
		targetSize:   targetSize,
		keepaliveSec: keepaliveSec,
		reconnDelay:  reconnDelay,
		readyCh:      make(chan *WarmConn, targetSize+1),
		refillCh:     make(chan struct{}, 1),
		ctx:          ctx,
		cancel:       cancel,
		onReady:      onReady,
		onError:      onError,
	}

	workers := 2
	for i := 0; i < workers; i++ {
		p.wg.Add(1)
		go p.fillWorker()
	}

	p.wg.Add(1)
	go p.healthLoop()

	p.triggerRefill()
	return p
}

func (p *WSPool) ReadyCount() int {
	return len(p.readyCh)
}

func (p *WSPool) TargetSize() int {
	return p.targetSize
}

func (p *WSPool) triggerRefill() {
	select {
	case p.refillCh <- struct{}{}:
	default:
	}
}

// Acquire mengambil koneksi WebSocket yang sudah melewati drain 301 dan 101 Switching Protocols.
func (p *WSPool) Acquire(ctx context.Context) (*WSConn, error) {
	if p.ctx.Err() != nil {
		return nil, errors.New("pool WebSocket sudah dihentikan")
	}

	for {
		select {
		case wc := <-p.readyCh:
			p.triggerRefill()
			if wc == nil || wc.Conn == nil {
				continue
			}
			if time.Since(wc.CreatedAt) > MaxPoolIdleAge {
				_ = wc.Conn.Close()
				continue
			}
			return wc.Conn, nil
		default:
			// Pool sementara kosong akibat lonjakan koneksi: tunggu singkat atau dial langsung
			p.triggerRefill()
			waitTimer := time.NewTimer(120 * time.Millisecond)
			select {
			case <-ctx.Done():
				waitTimer.Stop()
				return nil, ctx.Err()
			case <-p.ctx.Done():
				waitTimer.Stop()
				return nil, errors.New("pool WebSocket dihentikan")
			case wc := <-p.readyCh:
				waitTimer.Stop()
				p.triggerRefill()
				if wc != nil && wc.Conn != nil {
					if time.Since(wc.CreatedAt) > MaxPoolIdleAge {
						_ = wc.Conn.Close()
						continue
					}
					return wc.Conn, nil
				}
			case <-waitTimer.C:
				wc, err := p.dialFn(ctx)
				if err != nil {
					return nil, err
				}
				p.onceReady.Do(func() {
					if p.onReady != nil {
						p.onReady(wc.ServerIP, wc.ProxyIP)
					}
				})
				return wc.Conn, nil
			}
		}
	}
}

// Flush menutup seluruh koneksi menganggur di pool (misalnya saat IP modem berubah).
func (p *WSPool) Flush() {
	for {
		select {
		case wc := <-p.readyCh:
			if wc != nil && wc.Conn != nil {
				_ = wc.Conn.Close()
			}
		default:
			p.triggerRefill()
			return
		}
	}
}

func (p *WSPool) Close() {
	p.cancel()
	for {
		select {
		case wc := <-p.readyCh:
			if wc != nil && wc.Conn != nil {
				_ = wc.Conn.Close()
			}
		default:
			p.wg.Wait()
			return
		}
	}
}

func (p *WSPool) fillWorker() {
	defer p.wg.Done()

	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.refillCh:
		}

		for p.ctx.Err() == nil {
			current := len(p.readyCh) + int(p.inFlight.Load())
			if current >= p.targetSize {
				break
			}

			p.inFlight.Add(1)
			wc, err := p.dialFn(p.ctx)
			p.inFlight.Add(-1)

			if err != nil {
				if p.ctx.Err() != nil {
					return
				}
				if p.onError != nil {
					p.onError(err)
				}
				t := time.NewTimer(p.reconnDelay)
				select {
				case <-p.ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
				continue
			}

			p.onceReady.Do(func() {
				if p.onReady != nil {
					p.onReady(wc.ServerIP, wc.ProxyIP)
				}
			})

			select {
			case p.readyCh <- wc:
			default:
				_ = wc.Conn.Close()
			}
		}
	}
}

func (p *WSPool) healthLoop() {
	defer p.wg.Done()

	interval := time.Duration(p.keepaliveSec) * time.Second
	if interval < 3*time.Second {
		interval = 3 * time.Second
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
			count := len(p.readyCh)
			needRefill := count < p.targetSize

			for i := 0; i < count; i++ {
				select {
				case wc := <-p.readyCh:
					if wc == nil || wc.Conn == nil {
						needRefill = true
						continue
					}
					if time.Since(wc.CreatedAt) > MaxPoolIdleAge {
						_ = wc.Conn.Close()
						needRefill = true
						continue
					}
					if err := wc.Conn.Ping(); err != nil {
						_ = wc.Conn.Close()
						needRefill = true
						continue
					}
					select {
					case p.readyCh <- wc:
					default:
						_ = wc.Conn.Close()
					}
				default:
				}
			}

			if needRefill {
				p.triggerRefill()
			}
		}
	}
}
