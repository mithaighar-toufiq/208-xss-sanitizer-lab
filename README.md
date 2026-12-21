# 208 - XSS Sanitizer Lab (Cybersecurity)

Built by MITHAIGHAR TOUFIQ

Learn the three kinds of cross-site scripting (stored, reflected, DOM),
watch payloads render in a locked-down sandbox, and neutralize them with a
real allow-list HTML sanitizer written for this lab.

## Features
- Stored / reflected / DOM XSS explained in plain language
- 8 preset payloads: script tag, img onerror, javascript: link, SVG onload,
  div onclick, iframe srcdoc, data URL, style injection
- Vulnerable preview inside an iframe with sandbox and NO allow-scripts,
  so payloads render as markup but can never execute in this page
- Real allow-list sanitizer: only p, b, i, em, strong, a, ul, ol, li, br,
  code, blockquote, h3, h4 survive; only href/title on links, with a
  protocol allow-list; active elements dropped, unknown tags unwrapped
- Before/after code view with removed element/attribute counts
- 16-payload test corpus proving neutralization, safe formatting preserved
- Safe-coding checklist with progress

## How to run
Open `index.html` in any browser. No server, no internet, no build step.

## Safety and honest limits
For your own system and learning only. Never test payloads on other
people's sites or systems without permission. Payloads here never execute:
the preview iframe has no script permission and every code view is escaped.
This teaching sanitizer covers the common cases in its corpus, but for a
real production site use a maintained library such as DOMPurify plus a
Content-Security-Policy - browser parsing quirks keep finding new bypasses
in hand-rolled sanitizers.
