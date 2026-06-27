# Security Policy

## Supported Versions

This is a portfolio/demo project. Security fixes should be applied to the latest version of the main branch.

## Reporting a Vulnerability

If you find a vulnerability, please open a private report or contact the maintainer directly. Do not publish exploitable details before the issue is reviewed.

## Secrets and API Keys

ThreatLens uses environment variables for all third-party API keys:

- `NVD_API_KEY`
- `VIRUSTOTAL_API_KEY`
- `ABUSEIPDB_API_KEY`

Never commit `.env` or real API keys. Use `.env.example` as the public template.

If a key is accidentally committed:

1. Revoke or rotate the key immediately with the provider.
2. Remove it from the repository history if necessary.
3. Verify with a secret scan before pushing again.

## Deployment Notes

Before deploying ThreatLens publicly:

- Add authentication.
- Enable HTTPS.
- Use a production WSGI server.
- Add request rate limiting.
- Store secrets in a secret manager.
- Review third-party API terms and quotas.
