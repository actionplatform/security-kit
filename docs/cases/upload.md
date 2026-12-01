# File upload

The platform takes no file upload today. The case reads the API's own OpenAPI schema and fails when a multipart or octet-stream body appears, so a new upload route gets cases before it ships.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `UPLOAD-SURFACE` | medium | the OpenAPI schema lists no multipart or octet-stream request body outside the reviewed list; a new one fails until it has its own cases | WSTG-BUSL-08, WSTG-BUSL-09, OWASP CS: File Upload | - |
