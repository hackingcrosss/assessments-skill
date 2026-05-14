---
name: serverless-function-enumeration
description: >
  Enumerate serverless functions across AWS Lambda, Azure Functions, and GCP Cloud Functions
  including function listing, configuration analysis, API Gateway endpoint mapping, function
  URL enumeration, and event source mapping. Use when discovering serverless functions or
  API Gateway endpoints.
---

# Serverless Function Enumeration

## Purpose

Systematically discover and enumerate serverless functions, their configurations, triggers,
and associated API endpoints across major cloud providers. Identify misconfigurations such
as overly permissive IAM roles, exposed function URLs, sensitive environment variables, and
insecure API Gateway settings that could lead to data exposure or unauthorized execution.

## Prerequisites

- **Tools**: AWS CLI v2, Azure CLI (`az`), Google Cloud SDK (`gcloud`), curl, jq
- **Access**: Valid cloud credentials with read permissions or discovered API endpoints
- **Scope**: Written authorization to enumerate serverless resources in target accounts
- **Configuration**: CLI tools authenticated to target cloud accounts/subscriptions/projects

## Core Workflow

### Phase 1 - AWS Lambda Enumeration

1. List all Lambda functions:
   ```bash
   aws lambda list-functions --profile pentest --region us-east-1 | jq '.Functions[] | {FunctionName, Runtime, Handler, Role, LastModified}'
   ```

2. Enumerate across all regions:
   ```bash
   for region in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text --profile pentest); do
     echo "=== $region ==="
     aws lambda list-functions --profile pentest --region "$region" --query 'Functions[].FunctionName' --output text 2>/dev/null
   done
   ```

3. Get detailed function configuration:
   ```bash
   aws lambda get-function-configuration --function-name FUNCTION_NAME --profile pentest --region us-east-1
   ```

4. Extract environment variables from functions:
   ```bash
   aws lambda list-functions --profile pentest --region us-east-1 | \
     jq '.Functions[] | {FunctionName, Environment: .Environment.Variables}'
   ```

5. Search for sensitive environment variables:
   ```bash
   aws lambda list-functions --profile pentest --region us-east-1 | \
     jq -r '.Functions[] | select(.Environment.Variables != null) | "\(.FunctionName): \(.Environment.Variables | keys[])"' | \
     grep -iE 'secret|password|key|token|database|api_key|credentials'
   ```

6. Check function IAM roles and policies:
   ```bash
   ROLE_NAME=$(aws lambda get-function-configuration --function-name FUNCTION_NAME --profile pentest \
     --query 'Role' --output text | awk -F'/' '{print $NF}')
   aws iam get-role --role-name "$ROLE_NAME" --profile pentest
   aws iam list-attached-role-policies --role-name "$ROLE_NAME" --profile pentest
   aws iam list-role-policies --role-name "$ROLE_NAME" --profile pentest
   ```

7. Check function resource-based policies:
   ```bash
   aws lambda get-policy --function-name FUNCTION_NAME --profile pentest 2>/dev/null | jq '.Policy | fromjson'
   ```

8. List function URL configurations:
   ```bash
   aws lambda list-function-url-configs --function-name FUNCTION_NAME --profile pentest
   aws lambda get-function-url-config --function-name FUNCTION_NAME --profile pentest
   ```

### Phase 2 - AWS API Gateway Enumeration

1. List REST APIs:
   ```bash
   aws apigateway get-rest-apis --profile pentest --region us-east-1 | jq '.items[] | {id, name, description}'
   ```

2. Enumerate API resources and methods:
   ```bash
   API_ID="TARGET_API_ID"
   aws apigateway get-resources --rest-api-id "$API_ID" --profile pentest --region us-east-1 | \
     jq '.items[] | {id, path, resourceMethods: (.resourceMethods | keys)}'
   ```

3. Get method details and authorization:
   ```bash
   aws apigateway get-method --rest-api-id "$API_ID" --resource-id RESOURCE_ID \
     --http-method GET --profile pentest --region us-east-1 | \
     jq '{authorizationType, apiKeyRequired, methodIntegration: .methodIntegration.type}'
   ```

4. List API stages and deployments:
   ```bash
   aws apigateway get-stages --rest-api-id "$API_ID" --profile pentest --region us-east-1
   aws apigateway get-deployments --rest-api-id "$API_ID" --profile pentest --region us-east-1
   ```

5. Check for API keys:
   ```bash
   aws apigateway get-api-keys --include-values --profile pentest --region us-east-1
   ```

6. List HTTP APIs (API Gateway v2):
   ```bash
   aws apigatewayv2 get-apis --profile pentest --region us-east-1 | jq '.Items[] | {ApiId, Name, ProtocolType, ApiEndpoint}'
   aws apigatewayv2 get-routes --api-id API_ID --profile pentest --region us-east-1
   aws apigatewayv2 get-integrations --api-id API_ID --profile pentest --region us-east-1
   ```

7. Construct and test API endpoint URLs:
   ```bash
   # REST API format
   curl -s "https://API_ID.execute-api.REGION.amazonaws.com/STAGE/RESOURCE"
   # HTTP API format
   curl -s "https://API_ID.execute-api.REGION.amazonaws.com/RESOURCE"
   ```

### Phase 3 - Lambda Event Source and Trigger Mapping

1. List event source mappings:
   ```bash
   aws lambda list-event-source-mappings --function-name FUNCTION_NAME --profile pentest --region us-east-1
   ```

2. Check for S3 trigger configurations:
   ```bash
   aws s3api get-bucket-notification-configuration --bucket BUCKET_NAME --profile pentest
   ```

3. Check for SNS/SQS triggers:
   ```bash
   aws sns list-subscriptions --profile pentest --region us-east-1 | \
     jq '.Subscriptions[] | select(.Protocol == "lambda")'
   ```

4. Check for CloudWatch Events/EventBridge rules:
   ```bash
   aws events list-rules --profile pentest --region us-east-1
   aws events list-targets-by-rule --rule RULE_NAME --profile pentest --region us-east-1
   ```

5. List Lambda layers:
   ```bash
   aws lambda list-layers --profile pentest --region us-east-1
   aws lambda get-layer-version --layer-name LAYER_NAME --version-number 1 --profile pentest
   ```

### Phase 4 - Azure Functions Enumeration

1. List Function Apps:
   ```bash
   az functionapp list --query "[].{name:name, rg:resourceGroup, state:state, url:defaultHostName}" -o table
   ```

2. Get function app configuration:
   ```bash
   az functionapp config show --name FUNCTION_APP --resource-group RG_NAME
   az functionapp config appsettings list --name FUNCTION_APP --resource-group RG_NAME -o table
   ```

3. List individual functions within an app:
   ```bash
   az functionapp function list --name FUNCTION_APP --resource-group RG_NAME -o table
   ```

4. Get function keys:
   ```bash
   az functionapp keys list --name FUNCTION_APP --resource-group RG_NAME
   az functionapp function keys list --name FUNCTION_APP --function-name FUNC_NAME --resource-group RG_NAME
   ```

5. Check authentication settings:
   ```bash
   az functionapp auth show --name FUNCTION_APP --resource-group RG_NAME
   ```

6. Test function HTTP endpoints:
   ```bash
   curl -s "https://FUNCTION_APP.azurewebsites.net/api/FUNCTION_NAME"
   curl -s "https://FUNCTION_APP.azurewebsites.net/api/FUNCTION_NAME?code=FUNCTION_KEY"
   ```

### Phase 5 - GCP Cloud Functions Enumeration

1. List Cloud Functions:
   ```bash
   gcloud functions list --project PROJECT_ID
   gcloud functions list --project PROJECT_ID --format="table(name, status, runtime, httpsTrigger.url)"
   ```

2. Describe specific function:
   ```bash
   gcloud functions describe FUNCTION_NAME --project PROJECT_ID --region REGION
   ```

3. Get function IAM policy:
   ```bash
   gcloud functions get-iam-policy FUNCTION_NAME --project PROJECT_ID --region REGION
   ```

4. Check for allUsers/allAuthenticatedUsers invoker access:
   ```bash
   gcloud functions get-iam-policy FUNCTION_NAME --project PROJECT_ID --region REGION \
     --format=json | jq '.bindings[] | select(.members[] | test("allUsers|allAuthenticatedUsers"))'
   ```

5. List Cloud Functions v2 (Cloud Run based):
   ```bash
   gcloud functions list --gen2 --project PROJECT_ID
   gcloud run services list --project PROJECT_ID --format="table(metadata.name, status.url)"
   ```

6. Test HTTP-triggered functions:
   ```bash
   curl -s "https://REGION-PROJECT_ID.cloudfunctions.net/FUNCTION_NAME"
   curl -s -H "Authorization: Bearer $(gcloud auth print-identity-token)" \
     "https://REGION-PROJECT_ID.cloudfunctions.net/FUNCTION_NAME"
   ```

### Phase 6 - Cross-Provider Function URL Discovery

1. Enumerate Lambda function URLs:
   ```bash
   for fn in $(aws lambda list-functions --profile pentest --region us-east-1 --query 'Functions[].FunctionName' --output text); do
     url=$(aws lambda get-function-url-config --function-name "$fn" --profile pentest --region us-east-1 2>/dev/null | jq -r '.FunctionUrl // empty')
     [ -n "$url" ] && echo "$fn: $url"
   done
   ```

2. Test discovered function URLs for authentication requirements:
   ```bash
   curl -sv "FUNCTION_URL" 2>&1 | head -20
   curl -s -X POST "FUNCTION_URL" -H "Content-Type: application/json" -d '{"test":"pentest"}'
   ```

3. Enumerate API Gateway custom domain names:
   ```bash
   aws apigateway get-domain-names --profile pentest --region us-east-1
   aws apigatewayv2 get-domain-names --profile pentest --region us-east-1
   ```

4. Check for CORS misconfigurations on API endpoints:
   ```bash
   curl -sv -X OPTIONS "API_ENDPOINT" \
     -H "Origin: https://evil.com" \
     -H "Access-Control-Request-Method: POST" 2>&1 | grep -i "access-control"
   ```

## Quick Reference

| Test                          | Command                                                              |
|-------------------------------|----------------------------------------------------------------------|
| AWS Lambda list               | `aws lambda list-functions --profile pentest`                        |
| Lambda env vars               | `aws lambda get-function-configuration --function-name FN`           |
| Lambda URL config             | `aws lambda list-function-url-configs --function-name FN`            |
| API Gateway REST APIs         | `aws apigateway get-rest-apis --profile pentest`                     |
| API Gateway resources         | `aws apigateway get-resources --rest-api-id ID`                      |
| Azure Function Apps           | `az functionapp list`                                                |
| Azure function keys           | `az functionapp keys list --name APP --resource-group RG`            |
| GCP Cloud Functions           | `gcloud functions list --project PROJECT`                            |
| GCP function IAM              | `gcloud functions get-iam-policy FN --region REGION`                 |
| Test endpoint                 | `curl -s "ENDPOINT_URL"`                                             |

## Constraints

- Only enumerate serverless functions in accounts and subscriptions within engagement scope
- Do not invoke functions unless explicitly authorized for active testing
- Do not modify function configurations, environment variables, or IAM policies
- Treat extracted API keys and function keys as sensitive findings
- Do not exfiltrate function source code; confirm access and document the finding
- Report publicly accessible functions with no authentication immediately
- Avoid excessive API calls that could trigger rate limits or billing alerts
- Clean up any test data sent to function endpoints during authorized active testing
- Never store cloud credentials in output files or test results
