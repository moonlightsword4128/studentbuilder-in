# StudentBuilder-IN — Build and Audit Write-up

Built with AI assistance. I directed the project, tested it on my phone, decided the features and limits, and learned from every fix. This is my first portfolio piece.

## What it is

A personal website for a BTech student with three tools:

1. **Creator's Profile** — public, no login.
2. **Temporary Document Sharing** — Google sign-in to publish, an 8-character code to download without login, files up to 100 MB, expiry from 30 minutes to 3 days, then automatic deletion.
3. **Resume Builder** — guest use, 20 checks a day, data stays in the browser and clears after download.

Frontend on GitHub Pages. Backend on a Cloudflare Worker with a D1 database. Files in Cloudflare R2, with Backblaze B2 and Filebase as overflow storage. Every service stops or switches at 90% of its free limit, so the site stays at zero cost.

## The audit: 9 issues found and fixed in one day

After connecting the backend, the live site was tested like a real user — phone and desktop, signed in and signed out. Nine issues were found, fixed in batches, and re-verified:

1. **Sign-in did not stick.** Google login worked and the database showed 1 user and 5 sessions, but the phone still said "Not signed in". Cause: the session cookie was blocked between the two different domains. Fix: the session token is now also handed to the website directly and sent as a bearer token.
2. **File upload failed.** "File storage could not start the upload." Cause: the storage signature sorted its parameters in the wrong order, so R2 rejected every upload. Fix: correct byte-order sorting and AWS percent-encoding, plus a safe error code in the message so the next failure explains itself.
3. **Mobile menu clipped.** At 390px the navigation was 554px wide in a 332px box; Resume Builder, About and Rules were off-screen. Fix: a proper hamburger menu on mobile, desktop unchanged.
4. **Upload form lost its content.** Filling the form while signed out, then signing in, wiped the title and note. Fix: the draft is saved before the sign-in redirect and restored after, with a message saying so.
5. **"Refresh my uploads" did nothing when signed out.** Fix: it now says "Sign in with Google to see and refresh your uploads."
6. **Custom expiry fields wrapped unevenly.** Fix: the label moved to its own line, four fields in an even grid.
7. **Sign-out button visible while signed out.** Fix: hidden elements are now always hidden, even when a button style tries to show them.
8. **No favicon, no custom 404 page.** Fix: both added, matching the site design.
9. **No robots.txt or sitemap.xml.** Fix: both added so search engines can index the site correctly.

## Security pass

A later security review claimed the Google sign-in `return_to` parameter was an open redirect that could send a session token to an attacker's site. Checking the code showed that was not true: `return_to` was already allowlisted to the site's own origins, checked both when sign-in starts and again in the callback, so a foreign value silently fell back to the default origin. Tests now prove evil, `javascript:` and protocol-relative values cannot redirect elsewhere, and a foreign `return_to` is rejected visibly with `400 invalid_return_to` before Google is involved.

The same pass hardened the session flow: sign-in now returns a 120-second single-use exchange code instead of a token in the URL, the API sends HSTS and redirects HTTP to HTTPS, malformed JSON returns 400 instead of 500, and the page cannot be framed by another site. One known tradeoff remains: because the session token is kept in the browser, a future XSS bug could read it. That is why the site renders all user content as text, never as HTML, and why removing the token from the URL mattered.

## What I learned

- A working login is not the same as a working session. Checking the database (1 user, 5 sessions) proved the login worked and pointed at the cookie.
- Error messages should carry a safe reason code. "Could not start" taught nothing; "r2 403 SignatureDoesNotMatch" would have.
- Test at real phone width. The desktop site looked fine while three menu links were unreachable on mobile.
- Fix in batches, test once, deploy once. Data and build minutes are not free.
- Free tiers need a safety margin. Every limit here closes at 90%, before any charge can start.

## Honest status

Sign-in, text sharing, file upload and code download are verified working on a real phone. Resume download, Google branding verification and the custom domain application are the next steps.
