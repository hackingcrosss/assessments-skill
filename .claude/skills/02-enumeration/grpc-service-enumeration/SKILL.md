---
name: grpc-service-enumeration
description: >
  Discover gRPC services, enumerate methods and message types using reflection API,
  grpcurl, and protobuf definition extraction including gRPC-web endpoint discovery.
  Use when discovering gRPC services or enumerating protobuf definitions.
---

# gRPC Service Enumeration

## Purpose

Discover and enumerate gRPC services exposed by a target application, including service names,
method signatures, message type definitions, and streaming configurations. gRPC APIs are
increasingly common in microservices architectures and mobile backends, often running alongside
REST APIs or behind gRPC-web proxies. Because gRPC uses Protocol Buffers (protobuf) for message
serialization, full service enumeration requires extracting the protobuf schema to understand
available operations and craft valid requests for security testing.

## Prerequisites

- Target gRPC endpoint identified (host:port, typically port 50051 or custom)
- Tools installed: grpcurl, grpc_cli, grpcui, protoc
- Python with grpcio and grpcio-tools for scripting
- Go toolchain (optional) for building gRPC tools from source
- Proxy: mitmproxy with gRPC support or Burp with gRPC extensions
- Network access to the gRPC port (not blocked by firewall)
- Understanding of Protocol Buffers message format

## Core Workflow

### Phase 1: gRPC Endpoint Discovery

1. Scan for common gRPC ports:
   ```
   nmap -p 50051,50052,443,8443,9090,9443 -sV target.com
   ```
2. Identify gRPC services by protocol detection:
   ```
   # gRPC uses HTTP/2; check for h2 protocol support
   curl -s --http2 -I https://target.com:443 2>&1 | grep -i "http/2"

   # Test with grpcurl for service listing
   grpcurl -plaintext target.com:50051 list 2>&1
   grpcurl target.com:443 list 2>&1
   ```
3. Check for gRPC-web endpoints on HTTP/1.1:
   ```
   # gRPC-web uses standard HTTP/1.1 with specific content types
   curl -s -X POST https://target.com/grpc-web/ServiceName/MethodName \
     -H "Content-Type: application/grpc-web+proto" \
     -H "X-Grpc-Web: 1" \
     -i

   # Check for gRPC-web proxy paths
   for path in grpc grpc-web api/grpc rpc; do
     code=$(curl -s -o /dev/null -w "%{http_code}" \
       -X POST "https://target.com/${path}" \
       -H "Content-Type: application/grpc-web+proto")
     if [ "$code" != "404" ]; then
       echo "[*] /${path} -> $code"
     fi
   done
   ```
4. Detect Envoy or other gRPC proxies:
   ```
   curl -s -I https://target.com/ | grep -i "server\|x-envoy\|grpc"
   ```
5. Check for gRPC health check endpoint:
   ```
   grpcurl -plaintext target.com:50051 grpc.health.v1.Health/Check
   grpcurl target.com:443 grpc.health.v1.Health/Check
   ```

### Phase 2: Service Reflection Enumeration

1. List all available services using gRPC reflection:
   ```
   # Plaintext (no TLS)
   grpcurl -plaintext target.com:50051 list

   # With TLS
   grpcurl target.com:443 list

   # With TLS but skip verification
   grpcurl -insecure target.com:443 list

   # Expected output:
   # grpc.health.v1.Health
   # grpc.reflection.v1alpha.ServerReflection
   # myapp.v1.UserService
   # myapp.v1.OrderService
   ```
2. List methods for each discovered service:
   ```
   grpcurl -plaintext target.com:50051 list myapp.v1.UserService

   # Expected output:
   # myapp.v1.UserService.GetUser
   # myapp.v1.UserService.ListUsers
   # myapp.v1.UserService.CreateUser
   # myapp.v1.UserService.UpdateUser
   # myapp.v1.UserService.DeleteUser
   ```
3. Enumerate all services and their methods:
   ```
   # Script to enumerate all services and methods
   for service in $(grpcurl -plaintext target.com:50051 list); do
     echo "=== Service: $service ==="
     grpcurl -plaintext target.com:50051 list "$service"
     echo ""
   done
   ```

### Phase 3: Method Description and Message Type Discovery

1. Describe individual methods to get full signatures:
   ```
   grpcurl -plaintext target.com:50051 describe myapp.v1.UserService.GetUser

   # Expected output:
   # myapp.v1.UserService.GetUser is a method:
   # rpc GetUser ( .myapp.v1.GetUserRequest ) returns ( .myapp.v1.GetUserResponse );
   ```
2. Describe all methods in a service:
   ```
   grpcurl -plaintext target.com:50051 describe myapp.v1.UserService
   ```
3. Describe message types to understand the schema:
   ```
   grpcurl -plaintext target.com:50051 describe myapp.v1.GetUserRequest

   # Expected output:
   # myapp.v1.GetUserRequest is a message:
   # message GetUserRequest {
   #   int64 user_id = 1;
   # }

   grpcurl -plaintext target.com:50051 describe myapp.v1.GetUserResponse

   # Expected output:
   # myapp.v1.GetUserResponse is a message:
   # message GetUserResponse {
   #   int64 id = 1;
   #   string name = 2;
   #   string email = 3;
   #   string role = 4;
   #   google.protobuf.Timestamp created_at = 5;
   # }
   ```
4. Recursively describe all types for a service:
   ```
   # Get all type definitions
   for service in $(grpcurl -plaintext target.com:50051 list); do
     echo "=== Types for: $service ==="
     grpcurl -plaintext target.com:50051 describe "$service" 2>&1
   done > all-service-descriptions.txt
   ```

### Phase 4: Method Invocation and Testing

1. Invoke unary methods:
   ```
   # Simple request with JSON data
   grpcurl -plaintext -d '{"user_id": 1}' \
     target.com:50051 myapp.v1.UserService/GetUser

   # List all users
   grpcurl -plaintext -d '{}' \
     target.com:50051 myapp.v1.UserService/ListUsers

   # With authentication metadata
   grpcurl -plaintext \
     -H "Authorization: Bearer <token>" \
     -d '{"user_id": 1}' \
     target.com:50051 myapp.v1.UserService/GetUser
   ```
2. Test server streaming methods:
   ```
   grpcurl -plaintext -d '{"query": "test"}' \
     target.com:50051 myapp.v1.SearchService/StreamResults
   ```
3. Test client streaming methods:
   ```
   grpcurl -plaintext -d @ target.com:50051 myapp.v1.UploadService/Upload <<EOF
   {"chunk": "data1"}
   {"chunk": "data2"}
   {"chunk": "data3"}
   EOF
   ```
4. Test bidirectional streaming methods:
   ```
   grpcurl -plaintext -d @ target.com:50051 myapp.v1.ChatService/Chat <<EOF
   {"message": "hello"}
   {"message": "world"}
   EOF
   ```

### Phase 5: Protobuf Definition Extraction

1. Extract proto definitions from reflection:
   ```python
   import grpc
   from grpc_reflection.v1alpha import reflection_pb2
   from grpc_reflection.v1alpha import reflection_pb2_grpc
   from google.protobuf import descriptor_pb2

   channel = grpc.insecure_channel('target.com:50051')
   stub = reflection_pb2_grpc.ServerReflectionStub(channel)

   # List all services
   request = reflection_pb2.ServerReflectionRequest(
       list_services=""
   )
   responses = stub.ServerReflectionInfo(iter([request]))
   for response in responses:
       for service in response.list_services_response.service:
           print(f"Service: {service.name}")

           # Get file descriptor for each service
           file_request = reflection_pb2.ServerReflectionRequest(
               file_containing_symbol=service.name
           )
           file_responses = stub.ServerReflectionInfo(iter([file_request]))
           for file_response in file_responses:
               fd_proto = file_response.file_descriptor_response
               for fd_bytes in fd_proto.file_descriptor_proto:
                   fd = descriptor_pb2.FileDescriptorProto()
                   fd.ParseFromString(fd_bytes)
                   print(f"  File: {fd.name}")
                   for svc in fd.service:
                       print(f"  Service: {svc.name}")
                       for method in svc.method:
                           print(f"    Method: {method.name}")
                           print(f"      Input: {method.input_type}")
                           print(f"      Output: {method.output_type}")
   ```
2. Reconstruct .proto files from descriptors:
   ```
   # Use grpcurl to dump proto file content
   grpcurl -plaintext -protoset-out descriptors.bin \
     target.com:50051 describe myapp.v1.UserService

   # Decode the descriptor set
   protoc --decode google.protobuf.FileDescriptorSet \
     google/protobuf/descriptor.proto < descriptors.bin
   ```
3. Save extracted proto definitions for offline analysis and tooling.

### Phase 6: gRPC-Web Endpoint Testing

1. Identify gRPC-web service paths from JavaScript:
   ```
   # Search for gRPC-web client initialization
   grep -rn 'grpc-web\|GrpcWebClientBase\|grpcweb' ./js-files/*.js
   grep -oP 'ServiceClient\(["'"'"']([^"'"'"']+)' ./js-files/*.js

   # Search for service method calls
   grep -oP '\w+Service\.\w+' ./js-files/*.js | sort -u
   ```
2. Test gRPC-web endpoints:
   ```
   # gRPC-web uses specific content types
   curl -s -X POST https://target.com/myapp.v1.UserService/GetUser \
     -H "Content-Type: application/grpc-web+proto" \
     -H "X-Grpc-Web: 1" \
     -H "Accept: application/grpc-web+proto" \
     --data-binary "\x00\x00\x00\x00\x02\x08\x01" \
     -i
   ```
3. Use grpcwebproxy or Envoy to convert REST-style requests to gRPC:
   ```
   # If a grpc-web-text format is used
   curl -s -X POST https://target.com/myapp.v1.UserService/GetUser \
     -H "Content-Type: application/grpc-web-text" \
     -H "X-Grpc-Web: 1" \
     -d "AAAAAAIIAR=="  \
     -i
   ```

### Phase 7: Enumeration Without Reflection

1. If reflection is disabled, extract proto definitions from other sources:
   ```
   # Check for .proto files in mobile app APKs
   # Check for protobuf descriptors in compiled binaries
   # Check for proto definitions in public repositories
   # Check for gRPC-web generated JavaScript with type information
   ```
2. Brute-force service and method names:
   ```
   # Common gRPC service name patterns
   for service in UserService AuthService OrderService PaymentService \
     ProductService SearchService NotificationService AdminService \
     HealthService ConfigService UploadService AnalyticsService; do
     result=$(grpcurl -plaintext target.com:50051 describe "myapp.v1.${service}" 2>&1)
     if ! echo "$result" | grep -q "not found\|unknown"; then
       echo "[*] Found service: myapp.v1.${service}"
     fi
   done
   ```
3. Extract type information from gRPC error messages:
   ```
   # Send malformed requests and analyze error responses
   grpcurl -plaintext -d '{"invalid_field": "test"}' \
     target.com:50051 myapp.v1.UserService/GetUser 2>&1
   # Error messages may reveal valid field names
   ```
4. Use grpcui for interactive exploration (if reflection is available):
   ```
   grpcui -plaintext target.com:50051
   # Opens a web-based UI for exploring and testing gRPC services
   ```

### Phase 8: Authentication and Metadata Analysis

1. Test for unauthenticated access:
   ```
   grpcurl -plaintext -d '{}' \
     target.com:50051 myapp.v1.UserService/ListUsers
   ```
2. Test with different authentication metadata:
   ```
   # Bearer token
   grpcurl -plaintext \
     -H "Authorization: Bearer <token>" \
     -d '{"user_id": 1}' \
     target.com:50051 myapp.v1.UserService/GetUser

   # API key
   grpcurl -plaintext \
     -H "X-API-Key: <key>" \
     -d '{"user_id": 1}' \
     target.com:50051 myapp.v1.UserService/GetUser

   # Custom metadata
   grpcurl -plaintext \
     -H "X-User-Id: 1" \
     -H "X-Role: admin" \
     -d '{}' \
     target.com:50051 myapp.v1.AdminService/ListUsers
   ```
3. Enumerate metadata headers from error responses:
   ```
   # Check response trailers for error details
   grpcurl -plaintext -v -d '{}' \
     target.com:50051 myapp.v1.UserService/GetUser 2>&1 | \
     grep -i "trailer\|grpc-status\|grpc-message"
   ```
4. Document authentication requirements per service and method.

## Quick Reference

| Task                      | Tool      | Command                                         |
|---------------------------|-----------|--------------------------------------------------|
| List services             | grpcurl   | `grpcurl -plaintext HOST:PORT list`              |
| List methods              | grpcurl   | `grpcurl -plaintext HOST:PORT list SERVICE`      |
| Describe method           | grpcurl   | `grpcurl -plaintext HOST:PORT describe METHOD`   |
| Describe message type     | grpcurl   | `grpcurl -plaintext HOST:PORT describe TYPE`     |
| Invoke method             | grpcurl   | `grpcurl -plaintext -d JSON HOST:PORT METHOD`    |
| Interactive UI            | grpcui    | `grpcui -plaintext HOST:PORT`                    |
| Health check              | grpcurl   | `grpcurl HOST:PORT grpc.health.v1.Health/Check`  |
| Extract proto descriptors | grpcurl   | `grpcurl -protoset-out file.bin HOST:PORT desc`  |
| gRPC-web testing          | curl      | POST with `application/grpc-web+proto` content   |

## Constraints

- gRPC reflection must be enabled for automated enumeration; many production deployments disable it
- gRPC uses HTTP/2 which may not traverse all proxies and load balancers
- Binary protobuf payloads require proper encoding; JSON transcoding may not be available
- gRPC-web is a subset of gRPC and may not support all streaming patterns
- Some gRPC implementations use mTLS (mutual TLS) requiring client certificates
- Rate limiting on gRPC services may not return standard HTTP 429 responses
- Protobuf field numbers are significant; incorrect encoding produces silent failures
- Always test with both plaintext and TLS; some services only accept one
- Document all discovered services, methods, and their authentication requirements
- gRPC error codes differ from HTTP status codes; understand the gRPC status code mapping
