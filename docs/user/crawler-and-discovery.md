# Crawler and content discovery

The crawler walks a target automatically, following links and forms to build
out the site map; content discovery brute-forces hidden paths and endpoints.

## Crawling from seeds

Start a crawl from one or more seed URLs in the Crawl view or with
`crawler.start`. You give it seeds and a budget (how many requests, how deep),
and it follows links, forms and assets, recording each page it sees. It does
not run JavaScript. To also find the XHR and fetch endpoints a page calls, use
`crawler.start` with `mode` set to `browser`; this needs a Chromium binary, from
a Playwright install or named in `ARTEMIS_CHROMIUM`. Watch progress with `crawler.status`. Crawling generates outbound
traffic, so seeds must be in scope and the operator approves the launch.

## Content discovery

Content discovery uses a wordlist to probe for paths that are not linked
anywhere, such as admin pages, backup files and API endpoints. Run it with
`discovery.run`.
Like crawling it is a high-risk, traffic-generating action gated on scope and
approval.

## What you get

Discovered endpoints flow into the same site map as proxy traffic
(`sitemap.get`) and into the capture history, so you can then send interesting
requests to Repeater, Intruder or the scanner.
