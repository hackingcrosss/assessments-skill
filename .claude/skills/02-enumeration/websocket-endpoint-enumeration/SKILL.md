---
name: websocket-endpoint-enumeration
description: >
  Discover WebSocket endpoints, analyze WS/WSS protocol communication, enumerate message
  types and subscriptions, and identify undocumented WebSocket functionality.
  Use when discovering WebSocket endpoints or analyzing WebSocket communication.
---

# WebSocket Endpoint Enumeration

## Purpose

Discover and analyze WebSocket (WS/WSS) endpoints used by web applications for real-time
communication. WebSocket connections bypass traditional HTTP request-response patterns,
often implementing their own authentication, authorization, and message handling logic
that may be less rigorously secured than REST APIs. Enumeration covers endpoint discovery,
upgrade handshake analysis, message format identification, subscription enumeration, and
finding undocumented WebSocket functionality that may expose sensitive operations.

## Prerequisites

- Target web application identified with suspected real-time features (chat, notifications,
  live updates, dashboards, trading platforms, collaborative editing)
- Proxy configured: Burp Suite (WebSockets tab) or OWASP ZAP
- CLI tools: websocat, wscat (npm), curl for upgrade requests
- Browser developer tools (Network > WS filter)
- Python3 with websockets library for scripting
- JavaScript files from the application downloaded for endpoint extraction

## Core Workflow

### Phase 1: WebSocket Endpoint Discovery

1. Search JavaScript files for WebSocket connection URLs:
   ```
   # Search for WebSocket constructor calls
   grep -rn 'new WebSocket' ./js-files/*.js
   grep -rn "new WebSocket" ./js-files/*.js

   # Search for ws:// and wss:// protocol URLs
   grep -oP 'wss?://[^\s"'"'"']+' ./js-files/*.js | sort -u

   # Search for Socket.IO connection patterns
   grep -rn 'io\.connect\|io(' ./js-files/*.js
   grep -oP 'socketUrl["\s:=]+["'"'"']([^"'"'"']+)' ./js-files/*.js

   # Search for SockJS patterns
   grep -rn 'new SockJS\|SockJS(' ./js-files/*.js
   grep -oP 'sockjs["\s:=]+["'"'"']([^"'"'"']+)' ./js-files/*.js

   # Search for SignalR patterns
   grep -rn 'HubConnectionBuilder\|signalR' ./js-files/*.js
   ```
2. Test common WebSocket endpoint paths:
   ```
   for path in ws socket websocket ws/connect ws/v1 ws/v2 \
     socket.io signalr chat notifications live stream \
     feed updates events hub cable graphql-ws; do
     # Test WebSocket upgrade
     code=$(curl -s -o /dev/null -w "%{http_code}" \
       -H "Upgrade: websocket" \
       -H "Connection: Upgrade" \
       -H "Sec-WebSocket-Version: 13" \
       -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
       "https://target.com/${path}")
     if [ "$code" = "101" ] || [ "$code" = "200" ] || [ "$code" = "400" ]; then
       echo "[*] /${path} -> $code (potential WebSocket)"
     fi
   done
   ```
3. Check for Socket.IO endpoints (they respond to HTTP polling too):
   ```
   curl -s "https://target.com/socket.io/?EIO=4&transport=polling" -i
   curl -s "https://target.com/socket.io/?EIO=3&transport=polling" -i
   ```
4. Check for SignalR endpoints:
   ```
   curl -s "https://target.com/signalr/negotiate" -i
   curl -s "https://target.com/hub" -i
   curl -s "https://target.com/signalr/hubs" -i
   ```
5. Monitor browser Network tab filtered to WS connections while navigating the application.

### Phase 2: WebSocket Upgrade Handshake Analysis

1. Perform a manual WebSocket upgrade request:
   ```
   curl -s -i \
     -H "Upgrade: websocket" \
     -H "Connection: Upgrade" \
     -H "Sec-WebSocket-Version: 13" \
     -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
     -H "Origin: https://target.com" \
     "https://target.com/ws"
   ```
2. Analyze the upgrade response:
   ```
   # Successful upgrade returns:
   # HTTP/1.1 101 Switching Protocols
   # Upgrade: websocket
   # Connection: Upgrade
   # Sec-WebSocket-Accept: <hash>

   # Check for:
   # - Sec-WebSocket-Protocol (subprotocols supported)
   # - Sec-WebSocket-Extensions (compression, etc.)
   # - Set-Cookie (session management during upgrade)
   # - Custom headers
   ```
3. Test origin validation:
   ```
   # Test with no Origin header
   curl -s -i \
     -H "Upgrade: websocket" \
     -H "Connection: Upgrade" \
     -H "Sec-WebSocket-Version: 13" \
     -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
     "https://target.com/ws"

   # Test with attacker Origin
   curl -s -i \
     -H "Upgrade: websocket" \
     -H "Connection: Upgrade" \
     -H "Sec-WebSocket-Version: 13" \
     -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
     -H "Origin: https://evil.com" \
     "https://target.com/ws"
   ```
4. Test authentication requirements:
   ```
   # Try connecting without authentication
   websocat wss://target.com/ws

   # Try with session cookie
   websocat -H "Cookie: session=<value>" wss://target.com/ws

   # Try with Bearer token
   websocat -H "Authorization: Bearer <token>" wss://target.com/ws
   ```

### Phase 3: Connection Establishment and Message Capture

1. Connect using wscat:
   ```
   # Basic connection
   wscat -c wss://target.com/ws

   # With custom headers
   wscat -c wss://target.com/ws \
     -H "Cookie: session=<value>" \
     -H "Origin: https://target.com"

   # With subprotocol
   wscat -c wss://target.com/ws -s graphql-ws
   ```
2. Connect using websocat:
   ```
   # Basic connection
   websocat wss://target.com/ws

   # With headers
   websocat -H "Cookie: session=<value>" wss://target.com/ws

   # With origin
   websocat --origin https://target.com wss://target.com/ws
   ```
3. Connect using Python for automated analysis:
   ```python
   import asyncio
   import websockets
   import json

   async def connect_and_listen():
       uri = "wss://target.com/ws"
       headers = {
           "Cookie": "session=<value>",
           "Origin": "https://target.com"
       }
       async with websockets.connect(uri, extra_headers=headers) as ws:
           # Listen for initial messages
           for _ in range(10):
               try:
                   msg = await asyncio.wait_for(ws.recv(), timeout=5.0)
                   print(f"Received: {msg}")
               except asyncio.TimeoutError:
                   break

   asyncio.run(connect_and_listen())
   ```
4. Record all messages exchanged during connection establishment.

### Phase 4: Message Format Analysis

1. Capture and categorize message types:
   ```
   # Common message formats:
   # JSON: {"type":"message","data":{"text":"hello"}}
   # Protocol Buffers: binary data
   # MessagePack: binary data
   # Plain text: simple string messages
   # Custom delimited: type|data|timestamp
   ```
2. Identify the message protocol:
   ```
   # Socket.IO messages start with packet type numbers:
   # 0 = CONNECT, 1 = DISCONNECT, 2 = EVENT, 3 = ACK
   # Example: 42["message",{"text":"hello"}]

   # STOMP protocol messages:
   # CONNECT, SUBSCRIBE, SEND, UNSUBSCRIBE, etc.

   # GraphQL over WebSocket (graphql-ws):
   # {"type":"connection_init","payload":{}}
   # {"type":"subscribe","id":"1","payload":{"query":"..."}}
   ```
3. Analyze message structure:
   ```python
   import json

   # Parse captured messages
   messages = [
       '{"type":"ping"}',
       '{"type":"subscribe","channel":"updates"}',
       '{"type":"message","channel":"updates","data":{"id":1}}',
   ]

   for msg in messages:
       parsed = json.loads(msg)
       print(f"Type: {parsed.get('type')}")
       print(f"Keys: {list(parsed.keys())}")
       print(f"Full: {json.dumps(parsed, indent=2)}")
       print("---")
   ```
4. Document the message schema including required fields, optional fields, and data types.

### Phase 5: Subscription and Channel Enumeration

1. Identify available channels or topics:
   ```python
   import asyncio
   import websockets
   import json

   channels_to_test = [
       "updates", "notifications", "admin", "debug",
       "chat", "system", "alerts", "logs", "metrics",
       "events", "feed", "stream", "broadcast", "private",
       "public", "status", "health", "user", "trades",
   ]

   async def test_subscriptions():
       uri = "wss://target.com/ws"
       headers = {"Cookie": "session=<value>"}
       async with websockets.connect(uri, extra_headers=headers) as ws:
           for channel in channels_to_test:
               sub_msg = json.dumps({
                   "type": "subscribe",
                   "channel": channel
               })
               await ws.send(sub_msg)
               try:
                   response = await asyncio.wait_for(ws.recv(), timeout=2.0)
                   print(f"[*] Channel '{channel}': {response}")
               except asyncio.TimeoutError:
                   print(f"[-] Channel '{channel}': no response")

   asyncio.run(test_subscriptions())
   ```
2. Test for cross-user channel access:
   ```
   # Subscribe to channels belonging to other users
   # Example: user-specific channels like user/123, user/456
   # Test: Can user A subscribe to user B's channel?
   ```
3. Enumerate GraphQL subscriptions over WebSocket:
   ```python
   import asyncio
   import websockets
   import json

   async def graphql_ws_enum():
       uri = "wss://target.com/graphql"
       async with websockets.connect(uri, subprotocols=["graphql-ws"]) as ws:
           # Initialize connection
           await ws.send(json.dumps({"type": "connection_init", "payload": {}}))
           init_response = await ws.recv()
           print(f"Init: {init_response}")

           # Try introspection subscription
           sub = {
               "id": "1",
               "type": "start",
               "payload": {
                   "query": "subscription { __typename }"
               }
           }
           await ws.send(json.dumps(sub))
           try:
               resp = await asyncio.wait_for(ws.recv(), timeout=5.0)
               print(f"Subscription response: {resp}")
           except asyncio.TimeoutError:
               print("No subscription response")

   asyncio.run(graphql_ws_enum())
   ```

### Phase 6: Undocumented Functionality Discovery

1. Send malformed messages to trigger error responses that reveal supported types:
   ```python
   test_messages = [
       '{"type":"help"}',
       '{"type":"list"}',
       '{"type":"commands"}',
       '{"type":"info"}',
       '{"type":"debug"}',
       '{"type":"admin"}',
       '{"type":"status"}',
       '{}',
       'invalid json',
       '',
       '{"action":"list_channels"}',
       '{"command":"help"}',
   ]
   ```
2. Fuzz message type fields:
   ```python
   import asyncio
   import websockets
   import json

   async def fuzz_message_types():
       uri = "wss://target.com/ws"
       headers = {"Cookie": "session=<value>"}
       types_to_test = [
           "ping", "pong", "subscribe", "unsubscribe", "publish",
           "join", "leave", "auth", "authenticate", "login",
           "exec", "execute", "run", "eval", "query",
           "get", "set", "delete", "update", "create",
           "list", "info", "help", "debug", "trace",
           "admin", "config", "settings", "restart", "shutdown",
       ]
       async with websockets.connect(uri, extra_headers=headers) as ws:
           for msg_type in types_to_test:
               msg = json.dumps({"type": msg_type})
               await ws.send(msg)
               try:
                   resp = await asyncio.wait_for(ws.recv(), timeout=2.0)
                   print(f"[*] type='{msg_type}': {resp[:200]}")
               except asyncio.TimeoutError:
                   pass

   asyncio.run(fuzz_message_types())
   ```
3. Test for injection in message fields (prepare for vulnerability testing phase):
   ```
   # SQL injection in message data
   {"type":"search","query":"' OR 1=1 --"}

   # Command injection
   {"type":"exec","command":"id"}

   # Path traversal
   {"type":"file","path":"../../../etc/passwd"}
   ```

### Phase 7: Burp Suite WebSocket Analysis

1. In Burp Suite, navigate to the Proxy > WebSockets history tab.
2. Browse the application to trigger WebSocket connections.
3. Review captured WebSocket messages:
   - Identify all message types sent and received
   - Note the frequency and timing of messages
   - Look for authentication tokens in messages
   - Identify data that could be manipulated
4. Use Burp Repeater for WebSocket message replay:
   - Right-click a WebSocket message > Send to Repeater
   - Modify message fields and observe server responses
5. Use Burp Intruder with WebSocket messages for automated testing.

## Quick Reference

| Protocol     | Endpoint Pattern        | Discovery Method                          |
|--------------|-------------------------|-------------------------------------------|
| Raw WS       | /ws, /websocket         | JS analysis, path brute-force             |
| Socket.IO    | /socket.io/             | HTTP polling probe, JS references         |
| SignalR       | /signalr/, /hub         | negotiate endpoint, JS references         |
| SockJS       | /sockjs/                | Info endpoint, JS references              |
| STOMP        | /ws/stomp               | JS analysis, upgrade testing              |
| GraphQL WS   | /graphql                | graphql-ws subprotocol, JS references     |
| Action Cable | /cable                  | Rails JS references                       |
| Phoenix      | /socket                 | Elixir/Phoenix JS references              |

## Constraints

- WebSocket connections are persistent; be mindful of server resource consumption
- Rate limiting on WebSocket messages is application-dependent; start slowly
- Some WebSocket implementations require specific subprotocols in the upgrade request
- Binary message formats (Protocol Buffers, MessagePack) require appropriate decoders
- WebSocket traffic through corporate proxies may be blocked or modified
- Burp Suite Free Edition has limited WebSocket support; Professional is recommended
- Always test with valid authentication first to establish a baseline before testing unauthenticated
- Connection timeouts and keepalive mechanisms vary by implementation
- Document all discovered endpoints, message types, and channels for the engagement report
- Do not leave persistent WebSocket connections open after testing is complete
