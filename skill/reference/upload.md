# File uploads

## What it is

Accepting files from users is a security-heavy feature: the file's name, MIME type, content, and storage location are each their own attack surface. The bug bar is high because every wrong default — trusting `Content-Type`, storing under the web root, derived filenames, accepting any size — opens a different class of issue (XSS via served HTML, path traversal, RCE via image parsing libraries, denial of service via 50GB ZIP bombs).

The general posture: **validate by content, not by name**; **store outside the web root**; **serve from a different origin**; **bound size and rate**.

## How it fails

- **Trust `Content-Type` header**: client sends `Content-Type: image/png` while the body is `<script>...</script>`; server stores `.png`, web server later serves it as `text/html` because someone's pipeline rewrites by extension. XSS on your domain.
- **Trust file extension**: `evil.php.png` on a server with `mod_php` configured for `.php.*`.
- **Path traversal in filename**: `req.body.filename = "../../etc/cron.d/pwn"` and the server `path.join('/uploads', filename)` writes outside the intended directory. Ban-list `no-path-join-with-input`.
- **ZIP bomb / decompression bomb**: a 1KB `.zip` expands to 4GB on extract; or a "PNG" that's actually a billion-pixel header. Always cap decoded size and pixel count.
- **ImageMagick "Ghostscript" / convert RCE**: any image library that delegates SVG/PostScript/EPS to a system convert is RCE-prone. Disable delegate execution or use a pure-JS/Python decoder.
- **Polyglot files**: a file that is a valid JPEG AND a valid HTML — when served as JPEG it renders an image, when sniffed as HTML it XSSes.
- **Public storage misconfig**: S3 bucket `public-read` containing user PDFs that leak invoices.

## How to detect

- **Static (source review)**:
  - `node skill/scripts/ban-check.mjs <dir>` — flags path-join with user input.
  - Grep upload handlers: `grep -RE "multer|formidable|busboy|multipart|UploadedFile|MultipartFile"`.
  - For each handler, check: size limit set? `fileFilter` / MIME check on **content** (magic bytes)? Filename rewritten to a server-generated id?
- **Live (probe)**:
  - Only after `node skill/scripts/probe-auth.mjs <url>` returns `authorized: true`. Confirm storage endpoint serves with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`:
    ```bash
    curl -sI "$URL/uploads/example.png" | grep -E "Content-Type|Content-Disposition|X-Content-Type-Options"
    ```

## How to fix

Canonical pattern:

1. **Server-generate the filename** (UUID); store the original only as metadata.
2. **Bound size** at the framework (e.g., `bodyParser.raw({ limit: '10mb' })`), not just at the app layer.
3. **Sniff magic bytes** with a library (`file-type`, `python-magic`) and compare to your allowlist.
4. **Re-encode** images through a known-safe pipeline (`sharp` for Node, `Pillow` with `verify()` + `load()` for Python) — never serve the raw upload.
5. **Store outside the web root**, ideally on a separate origin (`files.app-cdn.example`) so any served HTML can't reach app cookies.
6. **Serve with `Content-Disposition: attachment`** and `X-Content-Type-Options: nosniff` to prevent MIME confusion.
7. **For S3/GCS**: bucket private; serve via signed URLs scoped to user + expiry.

### Stack snippets

**Express (`multer` + `file-type`)**:
```js
import multer from 'multer';
import { fileTypeFromBuffer } from 'file-type';
import { randomUUID } from 'node:crypto';
import path from 'node:path';

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024, files: 1 },
});

app.post('/upload', upload.single('file'), async (req, res) => {
  const detected = await fileTypeFromBuffer(req.file.buffer);
  const ALLOWED = new Set(['image/png','image/jpeg','image/webp']);
  if (!detected || !ALLOWED.has(detected.mime)) return res.status(415).end();
  const name = `${randomUUID()}.${detected.ext}`;
  await fs.writeFile(path.join('/var/uploads', name), req.file.buffer);
  res.json({ name });
});
```

**Next.js (App Router, route handler)**:
```ts
import { put } from '@vercel/blob';
import { fileTypeFromBuffer } from 'file-type';
export async function POST(req: Request) {
  const form = await req.formData();
  const file = form.get('file') as File;
  if (file.size > 10 * 1024 * 1024) return new Response('too large', { status: 413 });
  const buf = Buffer.from(await file.arrayBuffer());
  const ft = await fileTypeFromBuffer(buf);
  if (!ft || !['image/png','image/jpeg','image/webp'].includes(ft.mime)) {
    return new Response('bad type', { status: 415 });
  }
  const blob = await put(`uploads/${crypto.randomUUID()}.${ft.ext}`, buf, { access: 'public' });
  return Response.json({ url: blob.url });
}
```

**Django**:
```python
# settings.py
DATA_UPLOAD_MAX_MEMORY_SIZE = 10 * 1024 * 1024
FILE_UPLOAD_MAX_MEMORY_SIZE = 10 * 1024 * 1024

# views.py
import magic, uuid, pathlib
ALLOWED = {'image/png', 'image/jpeg', 'image/webp'}
def upload(request):
    f = request.FILES['file']
    mime = magic.from_buffer(f.read(2048), mime=True); f.seek(0)
    if mime not in ALLOWED: return HttpResponse(status=415)
    ext = {'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp'}[mime]
    name = f'{uuid.uuid4()}.{ext}'
    with open(pathlib.Path('/var/uploads') / name, 'wb') as out:
        for chunk in f.chunks(): out.write(chunk)
    return JsonResponse({'name': name})
```

**Flask**:
```python
from werkzeug.utils import secure_filename
import magic, uuid
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024
@app.post('/upload')
def upload():
    f = request.files['file']
    head = f.stream.read(2048); f.stream.seek(0)
    mime = magic.from_buffer(head, mime=True)
    if mime not in {'image/png','image/jpeg','image/webp'}: abort(415)
    name = f'{uuid.uuid4()}.{mime.split("/")[-1]}'
    f.save(os.path.join('/var/uploads', secure_filename(name)))
    return {'name': name}
```

**FastAPI**:
```python
from fastapi import UploadFile, File, HTTPException
import magic, uuid, aiofiles
@app.post('/upload')
async def upload(file: UploadFile = File(..., max_length=10*1024*1024)):
    head = await file.read(2048); await file.seek(0)
    mime = magic.from_buffer(head, mime=True)
    if mime not in {'image/png','image/jpeg','image/webp'}:
        raise HTTPException(415)
    name = f'{uuid.uuid4()}.{mime.split("/")[-1]}'
    async with aiofiles.open(f'/var/uploads/{name}', 'wb') as out:
        while chunk := await file.read(1024*1024):
            await out.write(chunk)
    return {'name': name}
```

**Rails (Active Storage)**:
```ruby
class Upload < ApplicationRecord
  has_one_attached :file
  validates :file, content_type: %w[image/png image/jpeg image/webp], size: { less_than: 10.megabytes }
end
# Don't trust uploaded filename; rely on Active Storage's randomized blob key.
# config/storage.yml -> use S3 with private ACL; serve via rails_blob_url which signs URLs.
```

**Spring**:
```java
@PostMapping("/upload")
public ResponseEntity<?> upload(@RequestParam("file") MultipartFile file) throws IOException {
  if (file.getSize() > 10L * 1024 * 1024) return ResponseEntity.status(413).build();
  Tika tika = new Tika();
  String mime = tika.detect(file.getBytes()); // content sniff
  if (!Set.of("image/png","image/jpeg","image/webp").contains(mime))
    return ResponseEntity.status(415).build();
  String name = UUID.randomUUID() + "." + mime.split("/")[1];
  Files.write(Paths.get("/var/uploads", name), file.getBytes());
  return ResponseEntity.ok(Map.of("name", name));
}
```

**Static sites**: N/A on the host; usually a direct-upload-to-S3 pattern with signed URLs from a serverless function — same content-sniff + UUID-rename rules apply.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- Upload reaches a code-execution sink (PHP under web root, ImageMagick with delegate exec) → **P0**.
- Path traversal allows writing outside the upload directory → **P0** (RCE-adjacent: `~/.ssh/authorized_keys`, cron).
- Served-as-HTML XSS via uploaded file on the app's origin → **P1**.
- DoS via missing size limits → **P2**.
- Public-by-default storage that leaks user data (S3 ACL `public-read`) → **P0** (data exfil).

## References

- OWASP: [File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- CWE-434: [Unrestricted Upload of File with Dangerous Type](https://cwe.mitre.org/data/definitions/434.html)
- CWE-22: [Path Traversal](https://cwe.mitre.org/data/definitions/22.html)
- ImageTragick (CVE-2016-3714) post-mortem
- `file-type`: <https://github.com/sindresorhus/file-type>
