---
name: soap-wsdl-enumeration
description: >
  Discover SOAP web services, enumerate WSDL definitions, extract operations and endpoints,
  analyze XML schemas, and identify hidden SOAP actions for security testing.
  Use when discovering SOAP web services or enumerating WSDL definitions.
---

# SOAP/WSDL Enumeration

## Purpose

Discover and fully enumerate SOAP (Simple Object Access Protocol) web services by locating
and parsing WSDL (Web Services Description Language) definitions. WSDL files provide a
complete blueprint of the web service including all operations, message formats, data types,
port bindings, and endpoint URLs. SOAP services are prevalent in enterprise environments,
financial systems, healthcare integrations, and legacy applications. Complete enumeration
enables targeted testing for injection, authentication bypass, XXE, and business logic
vulnerabilities specific to SOAP implementations.

## Prerequisites

- Target web application or web service URL identified
- Tools installed: SoapUI (Community or Pro), curl, xmllint
- Proxy configured (Burp Suite) for SOAP request interception
- Python3 with zeep, suds-community, or lxml for scripting
- Understanding of XML, XSD (XML Schema Definition), and SOAP envelope structure
- Wsdler Burp extension (optional) for WSDL parsing within Burp

## Core Workflow

### Phase 1: WSDL Discovery

1. Test common WSDL endpoint patterns:
   ```
   for suffix in "?wsdl" "?WSDL" "?wsdl=1" "/wsdl" ".wsdl" \
     "?singleWsdl" "?xsd=1" "?disco"; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/service${suffix}")
     if [ "$code" = "200" ]; then
       echo "[*] /service${suffix} -> $code (WSDL found)"
     fi
   done
   ```
2. Test common SOAP service paths:
   ```
   for path in /ws /soap /service /services /webservice /webservices \
     /api/soap /ws/v1 /asmx /svc /Service.asmx /WebService.asmx \
     /axis2/services /axis/services /soap/v1; do
     for suffix in "" "?wsdl" "?WSDL"; do
       code=$(curl -s -o /dev/null -w "%{http_code}" \
         "https://target.com${path}${suffix}")
       if [ "$code" = "200" ] || [ "$code" = "401" ] || [ "$code" = "403" ]; then
         echo "[*] ${path}${suffix} -> $code"
       fi
     done
   done
   ```
3. Check for UDDI (Universal Description, Discovery, and Integration):
   ```
   curl -s "https://target.com/uddi/inquire" -i
   curl -s "https://target.com/uddi/publish" -i
   ```
4. Search for WSDL references in HTML and JavaScript:
   ```
   curl -s https://target.com/ | grep -ioP 'wsdl|soap|xmlns:soap|soapaction'
   grep -rioP 'wsdl|\.asmx|\.svc|soapaction' ./js-files/*.js
   ```
5. Google dorking for WSDL files:
   ```
   site:target.com filetype:wsdl
   site:target.com inurl:wsdl
   site:target.com inurl:asmx
   site:target.com ext:asmx OR ext:svc
   ```
6. Download the WSDL document:
   ```
   curl -s "https://target.com/service?wsdl" -o service.wsdl
   xmllint --format service.wsdl > service-formatted.wsdl
   ```

### Phase 2: WSDL Parsing and Analysis

1. Parse WSDL to extract services and ports:
   ```
   # Using xmllint to extract service names
   xmllint --xpath "//*[local-name()='service']/@name" service.wsdl

   # Extract port types
   xmllint --xpath "//*[local-name()='portType']/@name" service.wsdl

   # Extract binding names
   xmllint --xpath "//*[local-name()='binding']/@name" service.wsdl
   ```
2. Extract all operations (methods):
   ```
   xmllint --xpath "//*[local-name()='operation']/@name" service.wsdl

   # Or using grep for quick extraction
   grep -oP 'operation name="[^"]*"' service.wsdl | sort -u
   ```
3. Extract endpoint URLs:
   ```
   grep -oP 'location="[^"]*"' service.wsdl | sort -u
   xmllint --xpath "//*[local-name()='address']/@location" service.wsdl
   ```
4. Extract SOAP actions:
   ```
   grep -oP 'soapAction="[^"]*"' service.wsdl | sort -u
   ```
5. Parse using Python zeep for comprehensive analysis:
   ```python
   from zeep import Client
   from zeep.transports import Transport
   from requests import Session

   session = Session()
   session.verify = False  # For self-signed certs
   transport = Transport(session=session)

   client = Client("https://target.com/service?wsdl", transport=transport)

   # List all services
   for service_name in client.wsdl.services:
       service = client.wsdl.services[service_name]
       print(f"\nService: {service_name}")

       for port_name in service.ports:
           port = service.ports[port_name]
           print(f"  Port: {port_name}")
           print(f"  Address: {port.binding_options.get('address', 'N/A')}")

           for op_name in port.binding.all():
               op = port.binding.get(op_name)
               print(f"    Operation: {op_name}")
               print(f"      Input: {op.input.body}")
               print(f"      Output: {op.output.body}")
   ```

### Phase 3: XML Schema (XSD) Analysis

1. Extract and download referenced XSD schemas:
   ```
   # Find XSD imports in the WSDL
   grep -oP 'schemaLocation="[^"]*"' service.wsdl | \
     sed 's/schemaLocation="//;s/"//' | while read schema_url; do
     echo "Downloading: $schema_url"
     curl -s "$schema_url" -o "schemas/$(basename $schema_url)"
   done
   ```
2. Analyze complex types defined in schemas:
   ```
   # Extract complex type names
   grep -oP 'complexType name="[^"]*"' service.wsdl schemas/*.xsd | sort -u

   # Extract element definitions
   grep -oP 'element name="[^"]*"' service.wsdl schemas/*.xsd | sort -u
   ```
3. Map input message types to operations:
   ```python
   from zeep import Client

   client = Client("https://target.com/service?wsdl")

   # Inspect input/output types for each operation
   for service in client.wsdl.services.values():
       for port in service.ports.values():
           for operation in port.binding.all():
               op = port.binding.get(operation)
               print(f"\nOperation: {operation}")
               # Show input parameters
               if hasattr(op.input, 'body') and op.input.body:
                   print(f"  Input type: {op.input.body.type}")
                   if hasattr(op.input.body.type, 'elements'):
                       for elem_name, elem in op.input.body.type.elements:
                           print(f"    - {elem_name}: {elem.type}")
   ```
4. Identify sensitive data types in schemas:
   ```
   grep -iE 'password|credential|token|secret|ssn|credit.?card|account' \
     service.wsdl schemas/*.xsd
   ```

### Phase 4: SoapUI Testing

1. Import the WSDL into SoapUI:
   - File > New SOAP Project
   - Enter the WSDL URL: `https://target.com/service?wsdl`
   - SoapUI automatically generates request templates for all operations
2. Review generated request templates for each operation.
3. Execute test requests:
   - Fill in sample values for required fields
   - Send the request and analyze the response
   - Note any authentication requirements or error messages
4. Use SoapUI features for enumeration:
   - Test Suite: Create systematic tests for all operations
   - Mock Service: Generate mock responses for analysis
   - Form view: Visualize the XML structure for each operation
5. Export all request templates for offline analysis and scripting.

### Phase 5: Manual SOAP Request Crafting

1. Construct and send SOAP requests with curl:
   ```
   curl -s -X POST https://target.com/service \
     -H "Content-Type: text/xml; charset=utf-8" \
     -H "SOAPAction: http://target.com/GetUser" \
     -d '<?xml version="1.0" encoding="utf-8"?>
   <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:tns="http://target.com/service">
     <soap:Header>
     </soap:Header>
     <soap:Body>
       <tns:GetUser>
         <tns:UserId>1</tns:UserId>
       </tns:GetUser>
     </soap:Body>
   </soap:Envelope>' -i
   ```
2. Test for SOAP 1.1 vs SOAP 1.2 support:
   ```
   # SOAP 1.1
   curl -s -X POST https://target.com/service \
     -H "Content-Type: text/xml; charset=utf-8" \
     -H "SOAPAction: http://target.com/GetUser" \
     -d '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
       <soap:Body><GetUser><UserId>1</UserId></GetUser></soap:Body>
     </soap:Envelope>'

   # SOAP 1.2
   curl -s -X POST https://target.com/service \
     -H "Content-Type: application/soap+xml; charset=utf-8; action=http://target.com/GetUser" \
     -d '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">
       <soap:Body><GetUser><UserId>1</UserId></GetUser></soap:Body>
     </soap:Envelope>'
   ```
3. Test without SOAPAction header:
   ```
   curl -s -X POST https://target.com/service \
     -H "Content-Type: text/xml" \
     -d '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
       <soap:Body><GetUser><UserId>1</UserId></GetUser></soap:Body>
     </soap:Envelope>' -i
   ```

### Phase 6: Hidden SOAP Action Discovery

1. Test for SOAP action spoofing:
   ```
   # Send request for one operation but specify SOAPAction of another
   curl -s -X POST https://target.com/service \
     -H "Content-Type: text/xml; charset=utf-8" \
     -H "SOAPAction: http://target.com/AdminOperation" \
     -d '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
       <soap:Body><GetUser><UserId>1</UserId></GetUser></soap:Body>
     </soap:Envelope>' -i
   ```
2. Fuzz SOAP action names:
   ```
   for action in GetUsers ListUsers CreateUser DeleteUser UpdateUser \
     GetAdmin AdminLogin GetConfig SetConfig GetLogs Export Import \
     Backup Restore Debug Test Ping Health Status; do
     code=$(curl -s -o /dev/null -w "%{http_code}" \
       -X POST https://target.com/service \
       -H "Content-Type: text/xml; charset=utf-8" \
       -H "SOAPAction: http://target.com/${action}" \
       -d '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
         <soap:Body><'${action}'/></soap:Body>
       </soap:Envelope>')
     if [ "$code" != "500" ] && [ "$code" != "404" ]; then
       echo "[*] SOAPAction ${action} -> $code"
     fi
   done
   ```
3. Test for operations not listed in WSDL:
   ```
   # Some services have operations that are implemented but not documented
   # Analyze error messages for clues about valid operation names
   curl -s -X POST https://target.com/service \
     -H "Content-Type: text/xml" \
     -H "SOAPAction: http://target.com/NonExistent" \
     -d '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
       <soap:Body><NonExistent/></soap:Body>
     </soap:Envelope>'
   # Error: "Operation 'NonExistent' not found" vs generic 500
   ```

### Phase 7: WS-Security and Authentication Analysis

1. Check for WS-Security requirements:
   ```
   # Look for WS-Security headers in WSDL policy
   grep -i 'ws-security\|wsse\|UsernameToken\|SecurityPolicy' service.wsdl

   # Test request without security headers
   curl -s -X POST https://target.com/service \
     -H "Content-Type: text/xml" \
     -d '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
       <soap:Body><GetUser><UserId>1</UserId></GetUser></soap:Body>
     </soap:Envelope>' -i
   ```
2. Test with WS-Security UsernameToken:
   ```
   curl -s -X POST https://target.com/service \
     -H "Content-Type: text/xml" \
     -d '<?xml version="1.0"?>
   <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
     <soap:Header>
       <wsse:Security>
         <wsse:UsernameToken>
           <wsse:Username>admin</wsse:Username>
           <wsse:Password>admin</wsse:Password>
         </wsse:UsernameToken>
       </wsse:Security>
     </soap:Header>
     <soap:Body>
       <GetUser><UserId>1</UserId></GetUser>
     </soap:Body>
   </soap:Envelope>' -i
   ```
3. Check for HTTP Basic/Bearer authentication on the SOAP endpoint.
4. Document authentication requirements per operation.

### Phase 8: Comprehensive Service Catalog

1. Create a complete service catalog from enumeration:
   ```
   # Template for each operation:
   # Operation Name:
   # SOAP Action:
   # Endpoint URL:
   # Input Message Type:
   # Input Parameters: (name, type, required)
   # Output Message Type:
   # Authentication Required: Yes/No
   # Notes:
   ```
2. Test each operation with minimal valid input to confirm accessibility.
3. Identify operations that handle sensitive data (PII, financial, credentials).
4. Map operations to business functions for business logic testing.

## Quick Reference

| Task                    | Tool/Method                | Command/Approach                              |
|-------------------------|----------------------------|-----------------------------------------------|
| WSDL discovery          | curl                       | `curl URL?wsdl`                               |
| Parse WSDL              | xmllint                    | `xmllint --format service.wsdl`               |
| Extract operations      | grep                       | `grep 'operation name=' service.wsdl`         |
| Extract endpoints       | grep                       | `grep 'location=' service.wsdl`               |
| Full schema analysis    | Python zeep                | `Client("URL?wsdl")`                          |
| Request generation      | SoapUI                     | Import WSDL, auto-generate templates          |
| Manual request          | curl                       | POST with SOAPAction header and XML body      |
| Hidden action discovery | curl + fuzzing             | Iterate SOAPAction values, check responses    |
| XSD analysis            | xmllint/grep               | Extract complexType and element definitions   |

## Constraints

- WSDL files can be very large in enterprise systems; download and parse locally
- Some WSDL files import external schemas that must also be downloaded
- SOAP 1.1 and 1.2 have different envelope namespaces and content types; test both
- WS-Security implementations vary widely; some require signed timestamps
- XML parsing must handle namespaces correctly; incorrect namespace handling causes failures
- Some SOAP services require specific XML element ordering; follow the WSDL schema exactly
- SOAPAction header spoofing may be blocked by well-configured services
- Rate limiting on SOAP services may manifest as SOAP fault responses, not HTTP 429
- Enterprise SOAP services often require VPN or internal network access
- Document all discovered operations with their full SOAP request templates for reporting
