---
name: third-party-integration-review
description: >
  Review third-party API integration source code for security vulnerabilities including
  API key handling, webhook signature validation, callback URL validation, OAuth token
  storage, rate limit handling, and error response information leakage. Use when
  reviewing third-party API integration source code for security vulnerabilities.
---

# Third-Party Integration Source Code Security Review

## Purpose

Systematically review code that integrates with third-party APIs and services to identify credential exposure, missing webhook signature verification, insecure callback handling, token storage vulnerabilities, and error handling that leaks sensitive information about internal systems or third-party configurations.

## Prerequisites

- Access to application source code (API client code, webhook handlers, config files)
- Understanding of the third-party APIs being integrated (Stripe, Twilio, AWS, SendGrid, etc.)
- Knowledge of HMAC-based webhook signature verification
- Familiarity with the application's secret management approach

## Core Workflow

### Phase 1: Identify Third-Party Integration Points

Map all external service integrations:

- API client initialization and credential loading
- Webhook receiver endpoints
- Callback/redirect URLs registered with third parties
- OAuth flows for third-party service access
- SDK initialization and configuration
- Scheduled jobs that call external APIs

Search for: `apiKey`, `api_key`, `secret`, `webhook`, `callback`, `stripe`, `twilio`, `sendgrid`, `aws`, `sdk`, `client`, `http.post`, `requests.post`, `fetch`, `axios`.

### Phase 2: API Key and Secret Handling Review

Examine how third-party credentials are stored and used:

**Vulnerable: Hardcoded API keys**
```python
# VULNERABLE - API keys in source code
STRIPE_SECRET_KEY = "sk_live_"
SENDGRID_API_KEY = "SG.xxxxxx.yyyyyy"

stripe.api_key = STRIPE_SECRET_KEY
```

**Vulnerable: Keys in configuration files committed to version control**
```javascript
// config/production.json - VULNERABLE if committed to git
{
  "stripe": {
    "secretKey": "sk_live_xxxxxxxxkey_here",
    "webhookSecret": "whsec_actual_secret"
  }
}
```

Also check for keys appearing in log statements during initialization or in error handling catch blocks.

**Secure: Environment-based key loading with validation**
```python
# SECURE - load from environment, validate presence, never log
import os

STRIPE_SECRET_KEY = os.environ.get('STRIPE_SECRET_KEY')
if not STRIPE_SECRET_KEY:
    raise RuntimeError("STRIPE_SECRET_KEY environment variable required")

# Validate key format without exposing value
if not STRIPE_SECRET_KEY.startswith(('sk_live_', 'sk_test_')):
    raise RuntimeError("Invalid Stripe key format")

stripe.api_key = STRIPE_SECRET_KEY
```

### Phase 3: Webhook Signature Validation Review

Examine webhook endpoint security:

**Vulnerable: No webhook signature verification**
```python
# VULNERABLE - accepts any POST to webhook endpoint
@app.route('/webhooks/stripe', methods=['POST'])
def stripe_webhook():
    event = json.loads(request.data)
    # No signature verification!
    if event['type'] == 'payment_intent.succeeded':
        fulfill_order(event['data']['object'])
    return '', 200
```

**Vulnerable: Signature checked but timing-unsafe comparison**
```python
# VULNERABLE - string comparison vulnerable to timing attack
@app.route('/webhooks/github', methods=['POST'])
def github_webhook():
    signature = request.headers.get('X-Hub-Signature-256')
    expected = 'sha256=' + hmac.new(
        WEBHOOK_SECRET.encode(), request.data, hashlib.sha256
    ).hexdigest()
    if signature == expected:  # Timing-unsafe comparison!
        process_event(request.json)
    return '', 200
```

**Secure: Proper HMAC verification with constant-time comparison**
```python
# SECURE - HMAC verification with constant-time comparison
import hmac
import hashlib

@app.route('/webhooks/github', methods=['POST'])
def github_webhook():
    signature = request.headers.get('X-Hub-Signature-256')
    if not signature:
        abort(401)

    expected = 'sha256=' + hmac.new(
        WEBHOOK_SECRET.encode(),
        request.data,
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(signature, expected):  # Constant-time comparison
        abort(401)

    event = request.json
    process_event(event)
    return '', 200
```

**Secure: Using provider SDK for verification**
```python
# SECURE - Stripe SDK handles signature verification
@app.route('/webhooks/stripe', methods=['POST'])
def stripe_webhook():
    payload = request.data
    sig_header = request.headers.get('Stripe-Signature')
    try:
        event = stripe.Webhook.construct_event(
            payload, sig_header, STRIPE_WEBHOOK_SECRET
        )
    except ValueError:
        abort(400)
    except stripe.error.SignatureVerificationError:
        abort(401)

    handle_stripe_event(event)
    return '', 200
```

### Phase 4: Callback URL Validation Review

Examine callback and redirect URL handling:

**Vulnerable: User-controlled callback URL**
```javascript
// VULNERABLE - callback URL from user input
app.post('/api/payment/initiate', (req, res) => {
  const session = await stripe.checkout.sessions.create({
    success_url: req.body.success_url,  // User-controlled!
    cancel_url: req.body.cancel_url,    // User-controlled!
    // Attacker redirects to phishing page after payment
  });
  res.json({ url: session.url });
});
```

**Vulnerable: SSRF via callback URL**
```python
# VULNERABLE - server fetches user-supplied callback URL
@app.route('/api/verify', methods=['POST'])
def verify_callback():
    callback_url = request.json.get('callback_url')
    # Attacker: callback_url = http://169.254.169.254/latest/meta-data/
    result = requests.post(callback_url, json={'status': 'verified'})
    return jsonify({'delivered': result.status_code == 200})
```

**Secure: Allowlisted callback URLs**
```python
# SECURE - only pre-registered callback URLs
ALLOWED_CALLBACKS = {
    'https://app.example.com/payment/success',
    'https://app.example.com/payment/cancel',
}

@app.route('/api/payment/initiate', methods=['POST'])
def initiate_payment():
    success_url = request.json.get('success_url')
    cancel_url = request.json.get('cancel_url')
    if success_url not in ALLOWED_CALLBACKS or cancel_url not in ALLOWED_CALLBACKS:
        abort(400, 'Invalid callback URL')
    session = stripe.checkout.sessions.create(
        success_url=success_url,
        cancel_url=cancel_url,
    )
    return jsonify({'url': session.url})
```

### Phase 5: OAuth Token Storage for Third Parties

Examine how tokens for third-party services are stored:

**Vulnerable: Tokens in plaintext database columns**
```python
# VULNERABLE - third-party tokens stored in plaintext
class UserIntegration(db.Model):
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    provider = db.Column(db.String(50))
    access_token = db.Column(db.String(500))   # Plaintext!
    refresh_token = db.Column(db.String(500))  # Plaintext!
```

Also check for tokens appearing in application logs during refresh or error handling.

**Secure: Encrypted token storage**
```python
# SECURE - tokens encrypted at rest with application-level encryption
from cryptography.fernet import Fernet

class UserIntegration(db.Model):
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    provider = db.Column(db.String(50))
    encrypted_access_token = db.Column(db.LargeBinary)
    encrypted_refresh_token = db.Column(db.LargeBinary)

    def set_access_token(self, token):
        self.encrypted_access_token = cipher.encrypt(token.encode())

    def get_access_token(self):
        return cipher.decrypt(self.encrypted_access_token).decode()
```

### Phase 6: Rate Limit Handling Review

Examine how third-party API rate limits are handled:

**Vulnerable: No rate limit handling (cascading failures)**
```python
# VULNERABLE - no retry logic, no backoff
def send_notification(user_id, message):
    response = requests.post(
        'https://api.twilio.com/2010-04-01/Messages',
        data={'To': user.phone, 'Body': message},
        auth=(TWILIO_SID, TWILIO_TOKEN)
    )
    # 429 responses ignored, silent failures
    return response.json()
```

**Secure: Exponential backoff with jitter**
```python
# SECURE - respect rate limits with exponential backoff
import time
import random

def call_api_with_backoff(url, data, max_retries=5):
    for attempt in range(max_retries):
        response = requests.post(url, json=data, timeout=30)
        if response.status_code == 200:
            return response.json()
        if response.status_code == 429:
            retry_after = int(response.headers.get('Retry-After', 0))
            backoff = max(retry_after, (2 ** attempt) + random.uniform(0, 1))
            logger.warning(f"Rate limited, backing off {backoff:.1f}s")
            time.sleep(backoff)
        elif response.status_code >= 500:
            time.sleep((2 ** attempt) + random.uniform(0, 1))
        else:
            break  # Client error, don't retry
    raise ExternalServiceError(f"API call failed: {response.status_code}")
```

### Phase 7: Error Response Information Leakage Review

Examine how third-party API errors are handled and exposed:

**Vulnerable: Third-party error details exposed to users**
```javascript
// VULNERABLE - raw third-party error forwarded to client
app.post('/api/charge', async (req, res) => {
  try {
    const charge = await stripe.charges.create({ amount: req.body.amount });
    res.json(charge);
  } catch (err) {
    // Exposes Stripe error details, account info, API version
    res.status(500).json({
      error: err.message,
      type: err.type,
      raw: err.raw,           // Full Stripe error object
      requestId: err.requestId // Internal Stripe request ID
    });
  }
});
```

**Secure: Mapped error responses**
```javascript
// SECURE - map third-party errors to generic user-facing messages
app.post('/api/charge', async (req, res) => {
  try {
    const charge = await stripe.charges.create({ amount: req.body.amount });
    res.json({ success: true, chargeId: charge.id });
  } catch (err) {
    logger.error('Payment failed', {
      stripeError: err.message,
      type: err.type,
      requestId: err.requestId
    });
    if (err.type === 'StripeCardError') {
      res.status(400).json({ error: 'Payment declined. Please try another card.' });
    } else {
      res.status(500).json({ error: 'Payment processing error. Please try again.' });
    }
  }
});
```

## Quick Reference

| Finding | Severity | Pattern |
|---------|----------|---------|
| Hardcoded API keys/secrets | Critical | String literals matching API key patterns |
| No webhook signature verification | Critical | Webhook endpoint without HMAC check |
| Timing-unsafe signature comparison | High | `==` instead of `hmac.compare_digest` |
| User-controlled callback URLs | High | Callback URL from request body/params |
| Third-party tokens in plaintext DB | High | OAuth tokens in unencrypted columns |
| API keys in logs | High | Key/token values in log statements |
| Third-party errors exposed to users | Medium | Raw provider error in API response |
| No rate limit handling | Medium | Missing retry/backoff for external calls |
| SSRF via callback URL | High | Server fetches user-supplied URL |
| Keys in committed config files | Critical | Credentials in version-controlled config |
| Missing request timeouts | Medium | HTTP calls without timeout parameter |

## Constraints

- Third-party API credentials must never appear in source code, logs, or error responses
- Webhook signature verification must use constant-time comparison (hmac.compare_digest or equivalent)
- Callback URLs must be validated against an allowlist or use server-generated URLs
- Third-party OAuth tokens must be encrypted at rest and never logged
- All outbound HTTP requests to third parties must have timeouts configured
- Rate limit responses (429) must be handled with exponential backoff
- Error responses from third parties must be mapped to generic user-facing messages
