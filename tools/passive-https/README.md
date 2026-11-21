# Passive HTTPS report

From a trusted checkout, run:

    node tools/passive-https/armor-live-report.mjs https://example.com/

Supply the exact authorized HTTPS URL, including the trailing slash for a
site root. The operator must repeat it interactively to approve one request.
Only run this for a URL you have permission to assess. This is a standalone,
opt-in CLI, not an automatic scan or an endpoint exposed by Armor.

The tool sends one HTTPS HEAD with no request body or credentials. It does not
follow redirects, contact private IP addresses, crawl, or issue an exploit
verdict. The report contains the HTTP status and selected security-header
presence flags. Header presence does not establish that a policy is effective.
HTTPS public IPv4 destinations are supported.

Run the DNS/transport-mocked tests without contacting a live endpoint:

    node --test tools/passive-https/armor-live-report.test.mjs

Offline file assessment is a separate workflow and is not enabled by this tool.
