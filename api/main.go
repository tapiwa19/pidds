package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/gorilla/websocket"
)

var ctx = context.Background()

// WebSocket upgrader
var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// Hub manages all WebSocket clients
type Hub struct {
	clients   map[*websocket.Conn]bool
	broadcast chan []byte
	mu        sync.Mutex
}

func newHub() *Hub {
	h := &Hub{
		clients:   make(map[*websocket.Conn]bool),
		broadcast: make(chan []byte, 256),
	}
	go h.run()
	return h
}

func (h *Hub) run() {
	for msg := range h.broadcast {
		h.mu.Lock()
		for conn := range h.clients {
			if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				conn.Close()
				delete(h.clients, conn)
			}
		}
		h.mu.Unlock()
	}
}

func (h *Hub) add(conn *websocket.Conn) {
	h.mu.Lock()
	h.clients[conn] = true
	h.mu.Unlock()
}

func (h *Hub) remove(conn *websocket.Conn) {
	h.mu.Lock()
	delete(h.clients, conn)
	h.mu.Unlock()
}

func (h *Hub) emit(event string, data interface{}) {
	payload := map[string]interface{}{
		"event":     event,
		"data":      data,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	select {
	case h.broadcast <- b:
	default:
	}
}

func main() {
	// Redis client
	rdb := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
		DB:   0,
	})

	if err := rdb.Ping(ctx).Err(); err != nil {
		log.Printf("WARNING: Redis not reachable: %v", err)
	} else {
		log.Println("Redis connected")
	}

	hub := newHub()
	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()

	// CORS
	r.Use(func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Content-Type,Authorization")
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}
		c.Next()
	})

	// Health check
	r.GET("/health", func(c *gin.Context) {
		redisOK := rdb.Ping(ctx).Err() == nil
		c.JSON(200, gin.H{
			"status":    "ok",
			"service":   "PIDDS API",
			"version":   "1.0.0",
			"redis":     redisOK,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
	})

	// Get all flagged IPs
	r.GET("/api/threats", func(c *gin.Context) {
		members, err := rdb.SMembers(ctx, "pidds:flagged_ips").Result()
		if err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
		threats := make([]map[string]interface{}, 0)
		for _, ip := range members {
			key  := "pidds:profile:" + ip
			data, err := rdb.Get(ctx, key).Result()
			if err != nil {
				continue
			}
			var profile map[string]interface{}
			if err := json.Unmarshal([]byte(data), &profile); err != nil {
				continue
			}
			profile["ip"] = ip
			threats = append(threats, profile)
		}
		c.JSON(200, gin.H{
			"threats": threats,
			"count":   len(threats),
		})
	})

	// Get top high risk IPs by anomaly score
	r.GET("/api/threats/top", func(c *gin.Context) {
		results, err := rdb.ZRevRangeWithScores(ctx, "pidds:high_risk_ips", 0, 19).Result()
		if err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
		top := make([]map[string]interface{}, 0)
		for _, z := range results {
			ip  := z.Member.(string)
			key := "pidds:profile:" + ip
			data, err := rdb.Get(ctx, key).Result()
			if err != nil {
				continue
			}
			var profile map[string]interface{}
			if err := json.Unmarshal([]byte(data), &profile); err != nil {
				continue
			}
			profile["ip"]            = ip
			profile["anomaly_score"] = z.Score
			top = append(top, profile)
		}
		c.JSON(200, gin.H{"top_threats": top, "count": len(top)})
	})

	// Get profile for a specific IP
	r.GET("/api/profile/:ip", func(c *gin.Context) {
		ip  := c.Param("ip")
		key := "pidds:profile:" + ip
		data, err := rdb.Get(ctx, key).Result()
		if err == redis.Nil {
			c.JSON(404, gin.H{"error": "profile not found"})
			return
		}
		if err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
		var profile map[string]interface{}
		if err := json.Unmarshal([]byte(data), &profile); err != nil {
			c.JSON(500, gin.H{"error": "failed to parse profile"})
			return
		}
		profile["ip"] = ip
		c.JSON(200, profile)
	})

	// System stats
	r.GET("/api/stats", func(c *gin.Context) {
		flaggedCount, _ := rdb.SCard(ctx, "pidds:flagged_ips").Result()
		highRiskCount, _ := rdb.ZCard(ctx, "pidds:high_risk_ips").Result()
		allKeys, _      := rdb.Keys(ctx, "pidds:profile:*").Result()
		c.JSON(200, gin.H{
			"total_profiles":  len(allKeys),
			"flagged_ips":     flaggedCount,
			"high_risk_ips":   highRiskCount,
			"timestamp":       time.Now().UTC().Format(time.RFC3339),
		})
	})

	// Manually inject an alert (for testing dashboard)
	r.POST("/api/alert", func(c *gin.Context) {
		var alert map[string]interface{}
		if err := c.ShouldBindJSON(&alert); err != nil {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
		hub.emit("alert", alert)
		c.JSON(200, gin.H{"status": "alert broadcast"})
	})

	// WebSocket endpoint — dashboard connects here for live feed
	r.GET("/ws", func(c *gin.Context) {
		conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
		if err != nil {
			log.Printf("WebSocket upgrade failed: %v", err)
			return
		}
		hub.add(conn)
		defer func() {
			hub.remove(conn)
			conn.Close()
		}()

		// Send welcome message
		hub.emit("connected", gin.H{
			"message": "PIDDS live feed connected",
			"version": "1.0.0",
		})

		// Keep connection alive — read messages from client
		for {
			_, _, err := conn.ReadMessage()
			if err != nil {
				break
			}
		}
	})

	log.Println("PIDDS API server starting on :3001")
	log.Println("WebSocket live feed on ws://localhost:3001/ws")
	if err := r.Run(":3001"); err != nil {
		log.Fatal(err)
	}
}