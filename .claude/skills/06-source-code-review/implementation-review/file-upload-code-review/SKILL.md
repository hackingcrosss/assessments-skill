---
name: file-upload-code-review
description: >
  Review file upload handling source code for security vulnerabilities including
  content-type validation, filename sanitization, storage location security, path
  traversal, size limits, and virus scanning integration. Use when reviewing file
  upload implementation source code.
---

# File Upload Implementation Source Code Review

## Purpose

Systematically review file upload handling code to identify unrestricted file upload vulnerabilities, path traversal via filenames, missing content validation, insecure storage configurations, and bypass vectors that enable remote code execution, data exfiltration, or denial of service.

## Prerequisites

- Access to application source code (upload handlers, storage utilities, validation logic)
- Understanding of file type detection methods (extension, MIME type, magic bytes)
- Knowledge of the target web server's file handling behavior (static file serving, CGI execution)
- Familiarity with the framework's file upload API (multer, Flask request.files, Spring MultipartFile)

## Core Workflow

### Phase 1: Locate Upload Handling Code

Identify all file upload entry points:

- Multipart form handlers and upload endpoints
- API endpoints accepting binary/base64 data
- Presigned URL generation for direct-to-storage uploads
- Chunked upload and resumable upload handlers
- Avatar/profile picture upload logic
- Document import/export features

Search for: `multipart`, `upload`, `file`, `multer`, `request.files`, `MultipartFile`, `formidable`, `busboy`, `presigned`, `putObject`, `blob`.

### Phase 2: Content-Type Validation Review

Examine how uploaded file types are validated:

**Vulnerable: Extension-only validation**
```python
# VULNERABLE - only checks extension, easily bypassed
ALLOWED_EXTENSIONS = {'.jpg', '.png', '.gif'}

def allowed_file(filename):
    ext = os.path.splitext(filename)[1].lower()
    return ext in ALLOWED_EXTENSIONS
# Attacker uploads: shell.php.jpg (double extension) or shell.php%00.jpg (null byte)
```

**Vulnerable: Client-supplied Content-Type trusted**
```javascript
// VULNERABLE - trusts client-sent MIME type
upload.single('file'), (req, res) => {
  if (!req.file.mimetype.startsWith('image/')) {
    return res.status(400).send('Only images allowed');
  }
  // Attacker sets Content-Type: image/png on a PHP file
  saveFile(req.file);
});
```

**Secure: Magic byte validation**
```python
# SECURE - validate magic bytes (file signature)
import magic

ALLOWED_MIMES = {'image/jpeg', 'image/png', 'image/gif'}

def validate_upload(file_storage):
    # Read first 2048 bytes for magic byte detection
    header = file_storage.read(2048)
    file_storage.seek(0)
    detected_mime = magic.from_buffer(header, mime=True)
    if detected_mime not in ALLOWED_MIMES:
        raise ValidationError(f"File type {detected_mime} not allowed")
    # Also validate extension matches detected type
    ext = os.path.splitext(file_storage.filename)[1].lower()
    expected_exts = MIME_TO_EXT.get(detected_mime, set())
    if ext not in expected_exts:
        raise ValidationError("Extension does not match file content")
```

### Phase 3: Filename Sanitization Review

Examine how uploaded filenames are handled:

**Vulnerable: Using original filename**
```python
# VULNERABLE - path traversal via filename
@app.route('/upload', methods=['POST'])
def upload_file():
    f = request.files['file']
    f.save(os.path.join('/uploads', f.filename))
    # Attacker filename: ../../../etc/cron.d/backdoor
```

**Vulnerable: Incomplete sanitization**
```javascript
// VULNERABLE - strips ../ but not encoded variants
function sanitize(filename) {
  return filename.replace(/\.\.\//g, '');
}
// Bypass: ....// becomes ../ after replacement
// Bypass: ..%2f or %2e%2e/ URL-encoded variants
```

**Secure: Generate new filename, discard original**
```python
# SECURE - generate UUID filename, preserve only validated extension
import uuid

def save_uploaded_file(file_storage, upload_dir):
    # Validate and extract extension
    original_ext = os.path.splitext(file_storage.filename)[1].lower()
    if original_ext not in ALLOWED_EXTENSIONS:
        raise ValidationError("Invalid extension")
    # Generate new filename
    new_filename = f"{uuid.uuid4().hex}{original_ext}"
    # Use os.path.join and verify the result stays within upload_dir
    target_path = os.path.join(upload_dir, new_filename)
    if not os.path.abspath(target_path).startswith(os.path.abspath(upload_dir)):
        raise ValidationError("Path traversal detected")
    file_storage.save(target_path)
    return new_filename
```

### Phase 4: Storage Location Review

Examine where uploaded files are stored:

**Vulnerable: Upload directory within web root**
```
project/
  public/          # Web root - directly served by web server
    uploads/       # VULNERABLE - uploaded files are web-accessible
      user_file.php  # Will be executed if PHP handler is active
  app/
```

**Vulnerable: Missing execution prevention**
```apache
# Missing .htaccess or nginx config to prevent execution in uploads dir
# Any uploaded .php, .jsp, .asp file will execute
```

**Secure: Storage outside web root with serving proxy**
```python
# SECURE - store outside web root, serve through application
UPLOAD_DIR = '/var/app-data/uploads'  # Not web-accessible

@app.route('/files/<file_id>')
def serve_file(file_id):
    file_record = db.get_file(file_id)
    if not file_record or file_record.owner_id != current_user.id:
        abort(404)
    return send_file(
        os.path.join(UPLOAD_DIR, file_record.stored_name),
        mimetype=file_record.mime_type,
        download_name=file_record.original_name,
        as_attachment=True  # Force download, prevent inline rendering
    )
```

### Phase 5: Size Limit and Resource Control Review

Examine upload size enforcement:

**Vulnerable: No size limit or only client-side limit**
```html
<!-- VULNERABLE - client-side only limit -->
<input type="file" maxlength="5000000">
<!-- No server-side enforcement -->
```

**Vulnerable: Size checked after full upload**
```python
# VULNERABLE - file fully loaded into memory before size check
@app.route('/upload', methods=['POST'])
def upload():
    f = request.files['file']
    data = f.read()  # Entire file in memory
    if len(data) > MAX_SIZE:
        return 'Too large', 413
```

**Secure: Streaming size enforcement**
```python
# SECURE - enforce at framework level before handler
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # 10MB

# And per-file in handler
@app.route('/upload', methods=['POST'])
def upload():
    f = request.files['file']
    # Read in chunks, enforce limit
    size = 0
    chunks = []
    while True:
        chunk = f.stream.read(8192)
        if not chunk:
            break
        size += len(chunk)
        if size > MAX_FILE_SIZE:
            raise RequestEntityTooLarge()
        chunks.append(chunk)
```

### Phase 6: Virus Scanning and Content Processing Review

Examine antivirus/malware scanning integration:

**Vulnerable: No scanning before storage/processing**
```javascript
// VULNERABLE - file stored and processed without scanning
app.post('/upload', upload.single('doc'), async (req, res) => {
  await processDocument(req.file.path);  // Process before scanning
  await moveToStorage(req.file.path);
  res.json({ success: true });
});
```

**Secure: Scan before processing**
```javascript
// SECURE - scan in quarantine before any processing
app.post('/upload', upload.single('doc'), async (req, res) => {
  const scanResult = await clamav.scanFile(req.file.path);
  if (scanResult.isInfected) {
    await fs.unlink(req.file.path);
    return res.status(400).json({ error: 'Malware detected' });
  }
  await processDocument(req.file.path);
  await moveToStorage(req.file.path);
  res.json({ success: true });
});
```

Review image processing for image-specific attacks:
```python
# Check for image processing vulnerabilities (ImageMagick, Pillow)
from PIL import Image

# SECURE - limit image dimensions to prevent decompression bombs
Image.MAX_IMAGE_PIXELS = 178956970  # ~13.4k x 13.4k

def process_image(file_path):
    img = Image.open(file_path)
    img.verify()  # Verify it's actually an image
    img = Image.open(file_path)  # Re-open after verify
    img.thumbnail((800, 800))
    img.save(output_path, format='JPEG')
```

### Phase 7: Presigned URL and Direct Upload Review

Examine presigned URL generation for cloud storage uploads:

**Vulnerable: Overly permissive presigned URL**
```python
# VULNERABLE - no content type restriction, long expiry
url = s3_client.generate_presigned_url(
    'put_object',
    Params={
        'Bucket': 'uploads',
        'Key': f'user-files/{user_id}/{filename}'  # User-controlled filename!
    },
    ExpiresIn=86400  # 24 hours
)
```

**Secure: Restricted presigned URL**
```python
# SECURE - restricted content type, short expiry, generated key
import uuid

safe_key = f"user-files/{user_id}/{uuid.uuid4().hex}"
url = s3_client.generate_presigned_url(
    'put_object',
    Params={
        'Bucket': 'uploads',
        'Key': safe_key,
        'ContentType': 'image/jpeg',  # Enforce content type
        'ContentLength': max_size       # Enforce size via condition
    },
    ExpiresIn=300  # 5 minutes
)
# Post-upload: validate the actual file content server-side
```

## Quick Reference

| Finding | Severity | Pattern |
|---------|----------|---------|
| No content validation (extension only) | Critical | Extension check without magic byte verification |
| Original filename used in storage path | Critical | `os.path.join(dir, file.filename)` |
| Upload directory in web root | Critical | Uploads stored under publicly served directory |
| No server-side size limit | High | Missing MAX_CONTENT_LENGTH or equivalent |
| Client-supplied MIME type trusted | High | `req.file.mimetype` used for validation |
| No antivirus scanning | Medium | Files stored/processed without malware check |
| Presigned URL with user-controlled key | High | User filename passed directly to S3 key |
| Missing execution prevention in uploads | Critical | No handler restriction in upload directory |
| Double extension bypass possible | High | `file.php.jpg` passes extension check |
| Image processing without limits | Medium | No MAX_IMAGE_PIXELS or dimension check |

## Constraints

- Never trust client-supplied Content-Type headers for security decisions
- Always generate new filenames server-side; never use original filenames in storage paths
- Upload directories must be outside the web root or have execution explicitly disabled
- Validate file content using magic bytes, not just extensions
- Size limits must be enforced server-side at the framework/middleware level
- Presigned URLs require post-upload validation of actual content
- Image processing libraries must be configured with decompression bomb protections
