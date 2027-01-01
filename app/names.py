# SPDX-License-Identifier: GPL-3.0-or-later
"""Turns technical process and domain names into names people recognise.

Raw names are what gets stored; translation happens when the page asks, so
adding an entry here also fixes the history.
"""
import ipaddress
import re

# raw app name (lower case) -> (plain name, what it does)
APPS = {
    "?": ("Not matched to a program", "Seen on the network, but too brief to link to a program"),
    "claude": ("Claude Code", "Anthropic's coding assistant"),
    "claude.exe": ("Claude Code", "Anthropic's coding assistant"),
    "codex": ("Codex", "OpenAI's coding assistant"),
    "git-remote-http": ("Git", "Code downloads and uploads"),
    "loom-recorder-production": ("Loom", "Screen recording"),
    "safari": ("Safari", "Web browser"),
    "google chrome": ("Google Chrome", "Web browser"),
    "google chrome h": ("Google Chrome", "Web browser"),  # macOS cuts long names short
    "slack": ("Slack", "Team chat"),
    "granola": ("Granola", "Meeting notes"),
    "code": ("VS Code", "Code editor and its plugins"),
    "zoom.us": ("Zoom", "Video calls"),
    "msteams": ("Microsoft Teams", "Chat and video calls"),
    "node": ("Node.js", "Not one program: an engine that other tools run on, such as build tools, local websites and AI assistants"),
    "python": ("Python", "Not one program: an engine that runs scripts and tools written in Python"),
    "ruby": ("Ruby", "Not one program: an engine that runs scripts and tools written in Ruby"),
    "java": ("Java", "Not one program: an engine that runs programs written in Java"),
    "curl": ("curl", "Command-line downloader"),
    "git-remote-https": ("Git", "Code downloads and uploads"),
    "git": ("Git", "Code downloads and uploads"),
    "dig": ("dig", "Looks up names on the network. Internet Monitor uses it to find the names of your devices"),
    "zsh": ("Terminal shell", "Runs commands in Terminal"),
    "-zsh": ("Terminal shell", "Runs commands in Terminal"),
    "postgres": ("PostgreSQL", "Database server"),
    "ssh": ("SSH", "Remote terminal"),
    "com.docker.backend": ("Docker", "Runs containers"),
    "com.docker.vpnkit": ("Docker", "Runs containers"),
}

# macOS background services, grouped by what they are for
_SERVICES = {
    ("iCloud sync", "iCloud Drive, backups and app data"):
        "cloudd bird brctl cloudphotod fileproviderd cloudpaird ckdiscretionaryd backupd-helper syncdefaultsd protectedcloudkeysyncing cloudkeychainproxy sosd keychainsharingmessagingd",
    ("iCloud Photos", "Uploads and downloads your photo library"):
        "photolibraryd photoanalysisd mediaanalysisd",
    ("macOS updates", "System updates and Apple downloads"):
        "softwareupdated mobileassetd softwareupdate_download_service suhelperd mobileactivationd",
    ("Background downloads", "macOS fetching files on behalf of apps and updates"): "nsurlsessiond",
    ("App Store", "App downloads and updates"):
        "appstoreagent appstored storedownloadd storeaccountd commerce storekitagent",
    ("Apple notifications", "Delivers alerts to your apps"): "apsd usernotificationsd",
    ("Website address lookup", "Finds the address of every site you open (DNS)"): "mdnsresponder mdnsresponderhelper",
    ("iMessage and FaceTime", "Messages, calls and device pairing"):
        "identityservicesd imagent imtransferagent avconferenced callservicesd facetimed rapportd",
    ("Mail, Calendar and Contacts sync", "Keeps your accounts up to date"):
        "accountsd calaccessd remindd dataaccessd contactsd addressbooksourcesync exchangesyncd",
    ("Apple account", "Sign-in and account checks"): "akd appleaccountd amsaccountsd amsengagementd",
    ("Find My", "Locates your devices"): "searchpartyd findmydeviced findmylocateagent fmfd icloud.findmydeviced",
    ("Location and maps", "Finds where you are"): "locationd geod mapspushd geodmaintenanced",
    ("Apple security checks", "Checks that apps and certificates are safe"):
        "trustd trustdfilehelper syspolicyd xprotectservice xprotect ocspd amfid",
    ("Siri, search and Apple Intelligence", "Suggestions and assistant features"):
        "assistantd parsecd parsec-fbf siriknowledged suggestd corespeechd modelmanagerd intelligenceplatformd spotlightknowledged searchpartyuseragent triald generativeexperiencesd",
    ("Apple usage reports", "Diagnostics sent to Apple"): "analyticsd submitdiaginfo symptomsd rtcreportingd diagnostics_agent",
    ("Music and TV", "Apple media services"): "amplibraryagent amsondevicestoraged mediaremoted itunescloudd",
    ("Weather, News and widgets", "Keeps widgets fresh"): "weatherd newsd chronod stocks",
    ("Privacy Relay", "Hides your browsing from your provider"): "networkserviceproxy",
    ("Time sync", "Keeps the clock right"): "timed sntp ntpd",
    ("Wi-Fi and network setup", "Connects you to networks"):
        "airportd configd wifip2pd wifianalyticsd captiveagent bootpd networkextension nesessionmanager",
    ("Windows file sharing", "Finds shared folders on your home network"): "netbiosd smbd",
    ("AirPlay and sharing", "Screen, audio and file sharing between devices"): "sharingd airplayxpchelper airplayuiagent coreduetd",
    ("Screen sharing", "Remote control of this Mac"): "screensharingd ardagent",
    ("Time Machine", "Backups"): "backupd",
    ("macOS core", "The system itself"): "kernel_task launchd",
    ("Screen Time", "Usage limits"): "screentimeagent familycircled",
}
SERVICES = {raw: plain for plain, raws in _SERVICES.items() for raw in raws.split()}

# domain ending -> service. The longest matching ending wins.
_SITES = {
    "YouTube": "youtube.com googlevideo.com ytimg.com youtu.be youtube-nocookie.com youtubei.googleapis.com ggpht.com",
    "Google Drive": "drive.google.com docs.google.com drive.googleapis.com drivefrontend-pa.googleapis.com",
    "Gmail": "mail.google.com gmail.com",
    "Google Meet": "meet.google.com stun.l.google.com",
    "Google Photos": "photos.google.com",
    "Google Ads and tracking": "doubleclick.net googlesyndication.com googleadservices.com google-analytics.com googletagmanager.com app-measurement.com adtrafficquality.google",
    "Google Chrome updates": "dl.google.com gvt1.com update.googleapis.com",
    "Google": "google.com googleapis.com gstatic.com googleusercontent.com gvt2.com google recaptcha.net",
    "Netflix": "netflix.com nflxvideo.net nflximg.net nflxso.net nflxext.com",
    "Disney+": "disneyplus.com disney-plus.net dssott.com bamgrid.com",
    "Prime Video": "primevideo.com aiv-cdn.net aiv-delivery.net pv-cdn.net",
    "Shahid": "shahid.net shahid.mbc.net",
    "Twitch": "twitch.tv ttvnw.net jtvnw.net",
    "Spotify": "spotify.com scdn.co spotifycdn.com",
    "TikTok": "tiktok.com tiktokcdn.com tiktokv.com ttwstatic.com byteoversea.com ibyteimg.com",
    "Instagram": "instagram.com cdninstagram.com",
    "WhatsApp": "whatsapp.com whatsapp.net",
    "Facebook": "facebook.com fbcdn.net fb.com facebook.net messenger.com",
    "X (Twitter)": "x.com twitter.com twimg.com t.co",
    "Snapchat": "snapchat.com sc-cdn.net snap.com",
    "LinkedIn": "linkedin.com licdn.com",
    "Reddit": "reddit.com redd.it redditmedia.com redditstatic.com",
    "Telegram": "telegram.org t.me telegram-cdn.org",
    "Discord": "discord.com discord.gg discordapp.com discordapp.net discord.media",
    "Slack": "slack.com slack-edge.com slackb.com slack-imgs.com",
    "Zoom": "zoom.us zoom.com zoomgov.com",
    "Microsoft Teams": "teams.microsoft.com teams.live.com skype.com",
    "OneDrive and SharePoint": "onedrive.com onedrive.live.com sharepoint.com 1drv.com",
    "Outlook": "outlook.com outlook.office.com outlook.office365.com",
    "Microsoft": "microsoft.com office.com office365.com live.com windows.com windowsupdate.com msftconnecttest.com azureedge.net microsoftonline.com msn.com bing.com office.net",
    "VS Code": "vscode-cdn.net visualstudio.com vscode.dev vsassets.io",
    "Claude": "claude.ai anthropic.com claude.com claudeusercontent.com",
    "ChatGPT": "openai.com chatgpt.com oaistatic.com oaiusercontent.com",
    "iCloud": "icloud.com icloud-content.com apple-cloudkit.com me.com",
    "iCloud Private Relay": "mask.icloud.com mask-h2.icloud.com mask.apple-dns.net",
    "Apple updates": "swcdn.apple.com updates.cdn-apple.com swdist.apple.com mesu.apple.com gdmf.apple.com updates-http.cdn-apple.com appldnld.apple.com",
    "App Store": "apps.apple.com itunes.apple.com apps.mzstatic.com osxapps.itunes.apple.com iosapps.itunes.apple.com",
    "Apple Music and TV": "music.apple.com tv.apple.com aod.itunes.apple.com hls.itunes.apple.com",
    "Apple notifications": "push.apple.com",
    "Apple": "apple.com mzstatic.com cdn-apple.com apple-dns.net aaplimg.com apple.news",
    "GitHub": "github.com githubusercontent.com githubassets.com github.io ghcr.io githubcopilot.com",
    "npm packages": "npmjs.org npmjs.com",
    "Python packages": "pypi.org pythonhosted.org",
    "Homebrew": "brew.sh",
    "Docker": "docker.com docker.io",
    "Hugging Face": "huggingface.co hf.co",
    "Vercel": "vercel.com vercel.app vercel-insights.com",
    "Notion": "notion.so notion.com notion-static.com",
    "Figma": "figma.com",
    "Loom": "loom.com loomcdn.com",
    "Granola": "granola.ai granola.so",
    "Dropbox": "dropbox.com dropboxapi.com dropboxusercontent.com dropboxstatic.com",
    "1Password": "1password.com 1passwordservices.com",
    "Amazon": "amazon.com amazon.eg amazon.ae amazon.sa media-amazon.com ssl-images-amazon.com",
    "Steam": "steampowered.com steamcontent.com steamserver.net steamstatic.com",
    "PlayStation": "playstation.com playstation.net",
    "Xbox": "xbox.com xboxlive.com",
    "Wikipedia": "wikipedia.org wikimedia.org",
    "Speed tests": "speedtest.net ookla.com fast.com speed.cloudflare.com",
    "Error and usage reporting": "sentry.io datadoghq.com segment.io segment.com mixpanel.com amplitude.com posthog.com launchdarkly.com statsig.com statsigapi.net featuregates.org intercom.io bugsnag.com",
    "Amazon cloud (used by many apps)": "amazonaws.com cloudfront.net awsglobalaccelerator.com",
    "Google cloud (used by many apps)": "run.app storage.googleapis.com cloudfunctions.net",
    "Microsoft cloud (used by many apps)": "azure.com windows.net azurewebsites.net trafficmanager.net",
    "Cloudflare (used by many apps)": "cloudflare.com cloudflareinsights.com cloudflare-dns.com workers.dev",
    "Akamai (used by many apps)": "akamai.net akamaiedge.net akamaihd.net akamaized.net edgekey.net edgesuite.net",
    "Fastly (used by many apps)": "fastly.net fastlylb.net",
}
SITES = {end: plain for plain, ends in _SITES.items() for end in ends.split()}
_TWO_PART = {"co", "com", "net", "org", "gov", "edu", "ac"}


def app(raw):
    """(plain name, explanation) for a stored app name."""
    raw = re.sub(r"@[\d.]+$", "", raw)  # tool@1.2.3
    system = raw.startswith("macos/")
    name = raw[6:] if system else raw
    if name.startswith("postgres:"):
        name = "postgres"
    if name == "Claude":  # the desktop app; "claude" is the coding tool
        return "Claude", "Claude desktop app"
    key = name.lower()
    if key.startswith("com.apple."):
        key = key[10:]
    if key in APPS:
        return APPS[key]
    if key in SERVICES:
        return SERVICES[key]
    if system:
        # nettop cuts names to 15 characters, so a cut name may match one start
        hits = {v for k, v in SERVICES.items() if len(key) >= 15 and k.startswith(key)}
        return hits.pop() if len(hits) == 1 else ("macOS: " + name, "Background service of macOS")
    return name, ""


BROWSERS = {"Google Chrome", "Safari", "Firefox", "Microsoft Edge", "Brave Browser", "Arc", "Opera", "Vivaldi",
            "Chromium", "Dia", "ChatGPT Atlas", "Comet", "DuckDuckGo", "Orion", "Tor Browser", "Zen"}


def browser_process(proc):
    """(plain name, what it does) for one of a browser's processes."""
    p = proc.lower()
    if "searchhelper" in p:
        return "Search suggestions", "Suggestions while you type"
    if "extension" in p:
        return "Browser extension", "An add-on with its own process"
    if "webkit.networking" in p or "helper" in p or p == "plugin-container":
        return "Page loader", "Loads every tab, and most extensions"
    return "Browser itself", "Sync, updates and suggestions"


def site(host):
    """Plain service name for a stored host name ('' when unknown)."""
    host = host.lower().rstrip(".")
    if not host:
        return "Unknown website"
    try:
        ipaddress.ip_address(host.strip("[]"))
        return "Unknown website"
    except ValueError:
        pass
    parts = host.split(".")
    for i in range(len(parts)):
        if ".".join(parts[i:]) in SITES:
            return SITES[".".join(parts[i:])]
    n = 3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in _TWO_PART else 2
    return ".".join(parts[-n:])
