<div align="center">

# Internet Monitor

**Find out where your home internet data really goes: which program, which website, which device, and how much.**

macOS · runs entirely on your Mac · no account, no cloud · GPL-3.0-or-later

[Why I built it](#why-i-built-it) · [Features](#features) · [Install](#install) · [How it works](#how-it-works) · [Design](#design) · [Privacy](#privacy-and-security) · [Limits](#limits)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/live-dark.png">
  <img src="docs/screenshots/live.png" alt="The Live page: current speed, data plan, and the programs, websites and devices using the most right now" width="900">
</picture>

</div>

> All screenshots use made-up sample data.

## Why I built it

My home internet has a monthly quota, and it kept flying by so fast that I could not explain it. My provider could tell me how much was gone, but not *what* had used it. macOS could show me process names such as `node` or `mobileassetd`, but not what they meant, or what they had used this month.

So I developed this to answer one question: **where does my internet quota go?**

Knowing was only half of it. Once I could see what was using the data, I wanted to do something about it, so the dashboard can also stop a program, disconnect a website, set a daily limit, or give the whole connection to the one thing that matters right now.

If your quota disappears faster than you expect, I hope it helps you too.

## Features

### See it live

Speed second by second, with programs, websites and devices sorted by who uses the most right now. One tap switches the same lists to today, the week or the month. Your data plan stays in view, with a forecast of when it runs out.

### Understand what is behind a name

<img src="docs/screenshots/details.png" alt="Details of Google Chrome: use over time, the websites it contacted, and what is behind it" width="800">

Every program has a plain name and an explanation, for example which tool is really running behind "Node.js". Open one to see its use over time and the websites it contacted. Browsers are split by website.

### Follow the connections

<img src="docs/screenshots/map.png" alt="Map of programs and devices linked to the websites they used" width="800">

The map shows what started what, and which websites it reached. A bigger bubble used more data. Choose one to see only its links.

### Take control

<img src="docs/screenshots/control.png" alt="The Control page: what uses the most now, low-data mode and rules at the top, then every program with its status, data use, and Boost and Stop buttons" width="800">

The top row shows what uses the most right now, low-data mode and your rules. Below it, every program or website has its status, its share of the data, and its buttons.

Stop a program or disconnect a website, and the app checks that it really happened.

### Boost one thing

<img src="docs/screenshots/boost.png" alt="Boosting Safari: choose what to pause, with a suggestion to let a call finish" width="800">

Give one program, process or website the connection by pausing everything else for a while. Likely calls, short jobs and nearly finished downloads are marked "Let it finish" and left running. Paused programs continue by themselves.

### Set rules

<img src="docs/screenshots/rules.png" alt="Rules: a daily limit, a monthly limit, allowed hours, and low-data mode" width="800">

- **Limits:** pause Dropbox after 2 GB a day, or block a website after 60 GB a month
- **Hours:** let backups run only from 23:00 to 06:00
- **Low-data mode:** pause the programs you choose on a phone hotspot, or near the end of your plan

### Look back, and hold your provider to account

<img src="docs/screenshots/activity.png" alt="Activity: the last 7 days with suggestions, and a record of provider outages" width="800">

Your last 7 days with suggestions for what to cut, and a dated record of outages and delays, ready to send to your provider.

### Compare devices

<img src="docs/screenshots/devices.png" alt="Devices: data use of a Mac, TV, phone and console compared over the day" width="800">

See every device on your network, and compare the data use of the ones you choose to record. [This needs some setup](#data-use-of-other-devices).

### Make it yours, in your language

<img src="docs/screenshots/arabic-live.png" alt="The Live page in Arabic, mirrored from right to left" width="800">

English and Arabic are included, for the dashboard, the notifications and the menu bar. Arabic mirrors the whole layout. Each language is one file, so [adding another](app/locales/README.md) needs no programming.

<img src="docs/screenshots/appearance.png" alt="Language and appearance settings: ready-made looks, colours, text size, spacing, corners, typeface and contrast" width="800">

Settings has five ready-made looks. You can also choose the theme, any accent colour, text size, spacing, corners, typeface, contrast, movement, speed units, clock and start page.

### And also

- **Alerts** for new programs, unusual use and your data plan, plus a weekly summary
- **Menu bar** display with the current speed and the data left
- **Lid closed** option for MacBooks on mains power
- **Every screen size**, in light and dark

<p align="center">
  <img src="docs/screenshots/phone-live.png" alt="Live page on a narrow screen" width="250">
  <img src="docs/screenshots/phone-rules.png" alt="Rules on a narrow screen" width="250">
  <img src="docs/screenshots/phone-map.png" alt="Map on a narrow screen, in dark mode" width="250">
</p>

The dashboard opens only on the Mac that runs it. These show a narrow window.

## Install

You need a Mac and about 10 minutes.

```bash
git clone https://github.com/abd-ghreeb/home-internet-monitor.git
cd home-internet-monitor
bash install.sh
```

The installer checks what is missing, offers to install [Zeek](https://zeek.org) with [Homebrew](https://brew.sh), asks for your data limit, asks for your Mac password once, and opens the dashboard at http://127.0.0.1:8377.

| Command | What it does |
|---|---|
| `bash install.sh --status` | Shows what is working |
| `bash install.sh --update` | Installs a newer version, keeps your data |
| `bash install.sh --remove` | Removes everything; asks before deleting your history |
| `sudo bash admin-step.sh --lid` | Allows running with the lid closed. Then switch it on in Settings |
| `sudo bash admin-step.sh --no-lid` | Removes that again |

## How it works

```mermaid
flowchart LR
  subgraph mac["Your Mac"]
    nettop["nettop<br>bytes per program"] --> monitor
    zeek["tcpdump + Zeek<br>bytes per website"] --> monitor
    ping["ping<br>line quality"] --> monitor
    monitor["monitor.py<br>recorder and local server"] <--> db[("SQLite<br>history")]
    guard["guard.py<br>rules and alerts"] <--> monitor
    monitor <--> page["Dashboard<br>127.0.0.1:8377"]
    monitor <--> bar["Menu bar"]
    monitor -- "block list" --> helper["Firewall helper<br>runs as admin"]
  end
  others["Other devices<br>(optional)"] -. "routed through this Mac" .-> zeek
```

It uses the Python that comes with Apple's command line tools and no Python or JavaScript packages. Zeek is the only thing to install.

| File | Purpose |
|---|---|
| `app/monitor.py` | Records data use, serves the dashboard, stops programs, blocks websites |
| `app/guard.py` | Rules, low-data mode, alerts, weekly summary, outages, Boost suggestions |
| `app/devices.py` | Finds devices on your network |
| `app/names.py`, `app/explain.py` | Plain names, and what is behind a process |
| `app/capture.zeek` | Reads connections |
| `app/menubar.js` | Menu bar item |
| `app/index.html` | The whole dashboard |
| `install.sh`, `admin-step.sh` | Setup, and the part that needs your password |
| `app/test_monitor.py` | Checks: run `/usr/bin/python3 app/test_monitor.py` |

## Design

- **Live first.** What uses the connection now is the first thing you see, and its action buttons are beside it.
- **Plain words.** Names people recognise, with the technical name one step away.
- **Honest numbers.** Gaps are hatched as "Not recorded", never drawn as zero. Unknown websites are labelled as unknown.
- **Safe actions.** Stopping something shows what will be affected, then checks the result. Pauses and blocks can be undone with one click.
- **Never colour alone.** Every warning also has an icon and words.

| Colour | Name | Used for |
|---|---|---|
| `#0a7fb0` | Blue | Download, this Mac |
| `#cc5a12` | Orange | Upload |
| `#0b7a2a` | Green | Working |
| `#8a5a00` | Amber | Needs attention |
| `#c62828` | Red | Problem, or an action that stops something |

## Data use of other devices

The Devices page lists everything on your network. Most home routers do not share how much data each device uses, so this Mac can measure it instead: you turn the feature on, then set that device's Wi-Fi to use this Mac as its router. The Devices page shows the exact values to enter.

Know this first:

- A recorded device **loses internet while this Mac sleeps, is off or is away**, until you set its Wi-Fi back to automatic. Use a Mac that stays home and plugged in.
- You see websites and amounts for other devices, never their programs.
- IPv6 traffic does not pass through this Mac, so it is not counted for other devices. It does not work while a VPN is on.
- Blocking a website also blocks it for recorded devices.
- Record only your own devices, or those whose owners agree. Recording someone without their consent may be illegal where you live.

## Privacy and security

- The dashboard answers only on this Mac. Your data is not sent to any server.
- It records website names and amounts, never page contents or what you type. Connection details are deleted after about a month.
- The monitor runs without admin rights. The admin step ([`admin-step.sh`](admin-step.sh), short enough to read first) lets your user read network packets and installs a small firewall helper. Only if you choose them, it also passes on traffic for recorded devices, or keeps the Mac awake with its lid closed.
- Turn on FileVault, so nobody can read the history from a stolen Mac. The installer warns you if it is off.

## Limits

- Amounts are measured on this Mac and can differ from your provider's. Enter the provider's total on the Live page to correct for it.
- Use on other networks, such as a phone hotspot or office Wi-Fi, is counted too.
- Some connections hide their website name; these show as "Unknown website".
- Programs and websites are measured separately and never match exactly.
- Rules and low-data mode pause programs, they do not slow them. A paused program freezes until it is allowed again. Browsers and VPN apps are never paused; set a rule for a website instead. Limits cover this Mac only
- "Let it finish" is a judgement from outside the program: encrypted transfers do not reveal their progress. A percentage appears only for large files saved at full size from the start
- With the lid option on, the Mac does not sleep by itself on mains power, even with the lid open. Never leave it running in a closed bag
- Boost cannot pause macOS services, such as updates and iCloud, and does not affect other devices. Browser tabs share one process, so a tab is boosted by its website, not on its own.
- Device types are guessed from device names; you can change them.
- Not yet tested: a Mac without Zeek already installed, recording a second real device, and screen readers.

## Licence

Copyright (C) 2027 [abd-ghreeb](https://github.com/abd-ghreeb)

GNU General Public License, version 3 or later: see [LICENSE](LICENSE). You may use, change and share it. If you share a changed version, you must share its source under the same licence. It comes with no warranty.
