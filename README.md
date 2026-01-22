# ZekiRecon: VirusTotal Link Sandbox (Chrome Extension, MV3)

Right-click any link to query VirusTotal without visiting the site. Get detailed threat analysis with malicious/suspicious/harmless detection rates.

## Features
- **Context menu scanning** - Right-click any link to scan with ZekiRecon
- **Real-time threat analysis** - Shows detailed scan results with malicious, suspicious, harmless, and undetected counts
- **Threat level indicator** - Visual threat status (Safe/Suspicious/Threat Detected/Unknown)
- **Auto-submission for new URLs** - Automatically submits URLs not yet in VirusTotal and polls for results
- **Detailed information** - Categories, reputation score, community votes, and full report links
- **Professional UI** - Dark theme with gradient accents, responsive design, and smooth animations
- **Secure API key storage** - Keys stored locally via `chrome.storage.local`

## Install

1. **Get a VirusTotal API Key**
   - Visit https://www.virustotal.com/gui/my-apikey
   - Sign up or log in to your VirusTotal account
   - Copy your free API key

2. **Install the Extension**
   - Open Chrome and go to `chrome://extensions`
   - Toggle **Developer mode** (top right)
   - Click **Load unpacked**
   - Select the `ZekiRecon` folder

3. **Configure API Key**
   - Right-click any link and select "Scan Link with ZekiRecon"
   - Setup page appears automatically if no API key is configured
   - Paste your API key and click "Save & Continue"
   - Tab closes automatically when saved

4. **Start Scanning**
   - Right-click any link to scan it instantly

## How It Works

1. Right-click a link → "Scan Link with ZekiRecon"
2. Extension fetches threat data from VirusTotal v3 API
3. Results display in a new tab with:
   - Threat level indicator (animated icon + status)
   - Detection rate percentage
   - Security vendor scan results
   - URL categories and reputation
   - Community votes
   - Link to full VirusTotal report

## Free Tier Limits
- **Request Rate:** 4 lookups/minute
- **Daily Quota:** 500 lookups/day
- **Monthly Quota:** 15.5K lookups/month
- **Commercial Use:** Not allowed (Premium required)

## Technical Details
- **Encoding:** URLs converted to Base64 (without padding) as required by VirusTotal v3 API
- **Auto-submission:** Unscanned URLs automatically submitted for analysis with polling
- **Polling:** Checks every 3 seconds for up to 60 seconds for scan completion
- **No eval():** Secure code with proper CSP compliance
- **Service Worker:** MV3 compliant with no background pages

## Permissions
- `contextMenus` - Add right-click menu on links
- `notifications` - Show scan notifications
- `storage` - Store API key locally
- `tabs` - Open setup/results pages
- `host_permissions: https://www.virustotal.com/*` - VirusTotal API requests

## Privacy & Security
- Your API key is stored **locally only** in Chrome's extension storage
- Keys are **never** sent anywhere except VirusTotal
- Extension requires explicit action (right-click) for each scan
- No telemetry or tracking
- All data processing happens client-side

## Troubleshooting

**"Analysis in Progress" keeps showing?**
- This is normal for new URLs. VirusTotal takes 30-60 seconds to analyze.
- The page will automatically update when analysis completes.

**401 Error?**
- Your API key is invalid. Go back to setup page and verify your key.

**404 or "No report"?**
- URL hasn't been scanned by VirusTotal yet.
- Extension automatically submits it and waits for analysis.

**Rate limited?**
- Free tier has 4 lookups/minute limit. Wait before scanning more.
- Upgrade to Premium for higher limits.
