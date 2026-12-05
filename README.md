# Security Header Analyzer

Inspect the security headers returned by one public HTTPS URL. The app shows the HTTP status and the observed header values. It checks selected values for X-Content-Type-Options and X-Frame-Options. Header requirements vary by site and response type.

The table covers CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, Cache-Control, COOP, CORP, and COEP.

## Run locally

Use Python 3.11 and explicitly select the public website policy.

```powershell
python -m pip install -r requirements.txt
$env:SHA_DESTINATION_POLICY = "public"
python -m streamlit run security_headers.py
```

On macOS or Linux, use `export SHA_DESTINATION_POLICY=public` before starting the app.

## Destination policies

| `SHA_DESTINATION_POLICY` | Behavior |
| --- | --- |
| `public` | Accepts public HTTPS websites by DNS hostname on TCP port 443. Individual hostname approval is unnecessary. |
| `allowlist` (default) | Accepts only exact hostnames in `SHA_ALLOWED_HOSTS`, a comma-separated list. An empty list disables checks. |

Invalid policy settings disable checks. Top-level Streamlit Secrets take precedence over environment settings. `SHA_ALLOWED_HOSTS` applies to allowlist mode.

Both policies reject URL credentials, IP literals, alternate ports, and DNS answers containing any non-public address. Each connection uses a vetted numeric address and verifies the certificate against the requested hostname. The app observes the initial response to one GET, leaves redirects unfollowed, and caps response headers at 64 KiB.

## Streamlit Community Cloud

Select this repository, the approved release branch, `security_headers.py` as the entry point, and Python 3.11.

To enable public website analysis in an isolated staging environment, set the policy at the top level of the app's Secrets settings.

```toml
SHA_DESTINATION_POLICY = "public"
```

### Outbound network isolation

Public address validation reduces SSRF exposure. The hosting network also needs to prevent the app process from reaching internal services, metadata, and control-plane endpoints over IPv4 and IPv6. This includes globally numbered addresses that the platform routes internally. Allow DNS through a trusted resolver and restrict website egress to public HTTPS on TCP 443. Keep sensitive services and privileged credentials outside the request worker's reach. [OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) · [Azure platform virtual IP](https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16)

Community Cloud publishes outbound source IPs. Its public documentation leaves per-app outbound firewall controls and platform-service reachability unverified for this deployment. Verify isolation in staging with a controlled HTTPS target, blocked destinations, and observed outbound traffic before opening the app to anonymous public use. If the host cannot enforce those restrictions, keep the app private or use a host with verifiable egress controls. [Community Cloud status and limitations](https://docs.streamlit.io/deploy/streamlit-community-cloud/status#ip-addresses) · [Streamlit trust and security](https://docs.streamlit.io/deploy/streamlit-community-cloud/get-started/trust-and-security)

### Abuse and resource limits

Each app process admits one check at a time with a three-second minimum interval between starts. Operating-system DNS lookup timing sits outside the socket and header deadlines, so a slow lookup can hold the slot. Anyone with access can direct repeated GET requests to public targets, which see the hosting provider's outbound IP. An anonymous deployment needs limits at its access layer, including shared quotas per client and destination across instances. Check resource use and have a way to respond to abuse reports. [Community Cloud resource limits](https://docs.streamlit.io/deploy/streamlit-community-cloud/manage-your-app#app-resources-and-limits)

Use the app only for legitimate header inspection. Avoid URLs containing credentials or sensitive query parameters. The checked website receives the URL path and query. Results are displayed on screen without persistent scan history.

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
