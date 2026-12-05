# Security Header Analyzer

Inspect the security headers returned by one approved HTTPS URL. The app shows the HTTP status and the observed header values. It checks selected values for X-Content-Type-Options and X-Frame-Options. Header requirements vary by site and response type.

The table covers CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, Cache-Control, COOP, CORP, and COEP.

## Run locally

Use Python 3.11 and install the dependency:

```powershell
python -m pip install -r requirements.txt
$env:SHA_ALLOWED_HOSTS = "your-site.example"
python -m streamlit run security_headers.py
```

On macOS or Linux, use `export SHA_ALLOWED_HOSTS="your-site.example"` before starting the app.

Replace the example hostname with a site you own or have permission to check. Configure multiple exact hostnames with a comma-separated list. The app leaves scanning unavailable when the allowlist is empty.

## Streamlit Community Cloud

Select this repository, the approved release branch, `security_headers.py` as the entry point, and Python 3.11.

In the app's Secrets settings, add the approved hostname at the top level:

```toml
SHA_ALLOWED_HOSTS = "your-site.example"
```

Before sharing the app, check one approved HTTPS URL and verify that the app rejects an unapproved hostname. A redirect produces an observation of the redirect response itself.

The app uses direct, TLS-verified connections and limits response headers to 64 KiB. DNS lookup timing is controlled by the operating system. The connection and response-header deadlines apply after DNS resolution. Each app process admits one check at a time with a three-second minimum interval between starts. Results are displayed on screen without persistent scan history.

## Tests

```bash
python -m unittest discover -s tests -v
```

The regression suite uses simulated DNS and sockets.

## Contributing

1. Fork the repo.
2. Create a feature branch.
3. Make your changes.
4. Open a pull request.
