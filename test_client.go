package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"time"

	"tailscale.com/control/controlbase"
	"tailscale.com/types/key"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Fetch server key via raw TCP (avoid net/http overhead)
	conn, err := net.DialTimeout("tcp", "127.0.0.1:8080", 5*time.Second)
	if err != nil {
		log.Fatal("dial /key: ", err)
	}
	conn.Write([]byte("GET /key HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
	buf := make([]byte, 4096)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := conn.Read(buf)
	conn.Close()

	// Parse key from HTTP response body
	body := buf[:n]
	for i := 0; i < len(body)-3; i++ {
		if body[i] == '\r' && body[i+1] == '\n' && body[i+2] == '\r' && body[i+3] == '\n' {
			body = body[i+4:]
			break
		}
	}
	var kr struct {
		PublicKey key.MachinePublic
	}
	if err := json.Unmarshal(body, &kr); err != nil {
		log.Fatalf("decode key: %v (body: %q)", err, string(body))
	}
	fmt.Println("server key:", kr.PublicKey.ShortString())

	// 2. Noise handshake via raw TCP
	machineKey := key.NewMachine()
	init, cont, err := controlbase.ClientDeferred(machineKey, kr.PublicKey, 1)
	if err != nil {
		log.Fatal("ClientDeferred: ", err)
	}

	conn2, err := net.DialTimeout("tcp", "127.0.0.1:8080", 5*time.Second)
	if err != nil {
		log.Fatal("dial /ts2021: ", err)
	}

	// Send HTTP upgrade with embedded handshake init
	initB64 := base64.StdEncoding.EncodeToString(init)
	reqStr := fmt.Sprintf("POST /ts2021 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\nX-Tailscale-Handshake: %s\r\n\r\n", initB64)
	if _, err := conn2.Write([]byte(reqStr)); err != nil {
		log.Fatal("write upgrade: ", err)
	}

	// Read 101 response
	conn2.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err = conn2.Read(buf)
	if err != nil {
		log.Fatal("read 101: ", err)
	}
	httpResp := string(buf[:n])
	fmt.Printf("HTTP: %s\n", httpResp[:min(len(httpResp), 80)])

	// Continue Noise handshake (response message is next on the wire)
	conn2.SetDeadline(time.Now().Add(5 * time.Second))
	noiseConn, err := cont(ctx, conn2)
	if err != nil {
		log.Fatal("noise handshake: ", err)
	}
	fmt.Printf("Noise OK! Peer: %s, Version: %d\n",
		noiseConn.Peer().ShortString(), noiseConn.ProtocolVersion())

	// Read EarlyNoise (server sends it as first encrypted frame)
	earlyBuf := make([]byte, 256)
	n, err = noiseConn.Read(earlyBuf)
	if err != nil {
		log.Fatal("read early noise: ", err)
	}
	fmt.Printf("EarlyNoise (%d bytes): %q\n", n, earlyBuf[:n])
	noiseConn.Close()
	fmt.Println("SUCCESS!")
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
