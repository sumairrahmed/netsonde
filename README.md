<p align="center">
  <img src="docs/images/banner.png" alt="Netsonde: know what’s new on your network. The app shows a list of devices with the ports that opened and closed" width="100%">
</p>

# Netsonde

A native Windows app for [Nmap](https://nmap.org). It finds the devices on your network, shows which ports are open, and points out what changed since the last scan.

It is written in Rust and draws its own window with [GPUI](https://www.gpui.rs). There is no browser engine inside. In our test, a list of 10,000 devices took about 150 MB of memory.

**[Download the newest version](https://github.com/sumairrahmed/netsonde/releases)** · [Manual](docs/manual.md) · [What is new](https://github.com/sumairrahmed/netsonde/releases)

> **Alpha.** Netsonde is ready to use, but still changes from version to version.

<p align="center">
  <img src="docs/images/devices.png" alt="The device list, with a chart of changes per scan and the details of one server" width="100%">
</p>

## What it does

- **Fast.** It finds open ports itself, many at a time, and lets Nmap look only at those. In our test, checking 1,000 ports of one PC took 22 seconds instead of 68, with versions included.
- **Shows results at once.** Devices and ports appear while the scan runs, and you can look at another network meanwhile.
- **Finds quiet devices too.** On your own network it asks for hardware addresses, which every device has to answer, even when its firewall ignores Nmap.
- **Tells you what a device is.** Hostname, vendor, model, type and system, from the hardware address and from what the device says about itself. Guesses are marked as guesses.
- **Keeps track of changes.** New devices, ports that opened or closed, devices that left. A change stays on the list until you mark it as expected.
- **Watches by itself.** Plan a scan for every hour, day or week. Windows starts it, also when Netsonde is closed, and you get a notification when something changed.
- **Stays out of the way.** Close the window, and Netsonde keeps scanning from the tray.
- **Scans several networks at once.** Up to three side by side, and more wait for their turn.
- **Shows the real cabling.** Managed switches tell which device is on which port, and the map draws it. Other maps only group devices.
- **Checks UDP too.** DNS, DHCP, SNMP, VPN and other services that a TCP scan cannot see.
- **Takes your old scans along.** Import what Nmap or Zenmap saved, and compare new scans with it.
- **Keeps networks apart.** Home and office can use the same addresses without their scans being mixed up.
- **Lets you name things.** Give devices names and notes; they follow a device when its address changes.
- **Runs Nmap's scripts safely.** Nine ready checks with answers in plain words, and all other scripts with a warning before the risky ones.
- **Writes reports.** Web page, spreadsheet, Markdown or JSON.
- **Keeps itself up to date.** It tells you about a new version, and installs it when you say so.
- **Hides nothing.** The exact Nmap command is always on screen, and you can copy it.

<table>
  <tr>
    <td width="50%"><img src="docs/images/changes.png" alt="The list of changes to review"><br><b>Changes</b>: what is new since last time</td>
    <td width="50%"><img src="docs/images/cables.png" alt="The map with every device on the port of its switch"><br><b>Cabling</b>: which device is on which port, told by your switches</td>
  </tr>
  <tr>
    <td><img src="docs/images/scans.png" alt="Planned scans above the list of finished ones"><br><b>Planned scans</b>: Windows starts them, also when Netsonde is closed</td>
    <td><img src="docs/images/newscan.png" alt="Setting up a new scan, with the Nmap command beside it"><br><b>New scan</b>: every choice shows in the command</td>
  </tr>
  <tr>
    <td><img src="docs/images/scripts.png" alt="Ready checks with their answers"><br><b>Scripts</b>: checks with plain answers</td>
    <td><img src="docs/images/map.png" alt="The map with devices grouped by type"><br><b>Map</b>: an open canvas you can arrange</td>
  </tr>
</table>

The pictures show a made-up office network.

## What you need

| | |
|---|---|
| **Windows** | Windows 10 or 11, 64-bit |
| **[Nmap](https://nmap.org/download.html)** | Installed separately. Netsonde finds it by itself. A recent version knows more devices and services |
| **Space** | About 25 MB, plus your scan history |
| **Administrator rights** | Not needed to install for yourself, or for normal scans |
| **Npcap** | Only for UDP, to recognise operating systems and for half-open scans. It comes with Nmap's installer |

For those kinds of scan, Windows asks for administrator rights each time, and only Nmap gets them.

## Install it

1. Install [Nmap](https://nmap.org/download.html). Keep Npcap ticked in its installer if you want to recognise operating systems.
2. Get Netsonde from the [releases](https://github.com/sumairrahmed/netsonde/releases):

   | File | For |
   |---|---|
   | `netsonde-…-setup.exe` | Installing it, for yourself or for everyone on the PC |
   | `netsonde-…-portable.zip` | Running it from any folder or a USB stick. Unpack it first |
   | `SHA256SUMS.txt` | Checking the download |

3. Start Netsonde, choose your network at the top, and press **Scan network**.

The files are not signed yet, so Windows may warn about an unknown publisher. To check a download, compare the result of this with `SHA256SUMS.txt`:

```powershell
Get-FileHash .\netsonde-*-setup.exe
```

**Updates.** Netsonde looks for a new version when it starts and once a day. **Update available** then appears above Settings, and your scan history stays. To update by hand, run the newer setup file.

**Many PCs.** Run the setup file with `--quiet --all` as administrator, and it installs for everyone without asking anything. [All options](docs/development.md#releases)

**Uninstalling.** Use Settings, Apps in Windows. Your scan history stays, unless you tick that it should be deleted.

## Build it yourself

Install [Rust](https://rustup.rs) with the MSVC toolchain and the Windows SDK, then:

```powershell
cargo run --release -p netsonde
```

To look around without scanning anything, start it with a made-up network:

```powershell
cargo run --release -p netsonde -- --sample
```

## Privacy

Netsonde has no account and no telemetry. Scan history, names and notes stay in one file on your PC, which is not encrypted. Vendors are looked up in a file of your own Nmap, not online. Three things can reach others: Nmap asks your DNS server for device names, and scripts marked "Tells an outside service" do so after you agree. And GitHub is asked for a newer version of Netsonde when it starts and once a day, which can be turned off in Settings.

## Scan only what you may

Scanning networks without permission can be illegal. Use Netsonde on networks you own or are allowed to test. It asks before it opens public addresses, and you can list addresses it must never touch.

## Not there yet

IPv6, SNMP version 3 for switches, and scripts over UDP. The [plan](PLAN.md) says what comes next.

## Something wrong, or missing?

[Tell me](https://github.com/sumairrahmed/netsonde/issues/new/choose). Reports about managed switches help most right now, because the cabling has only been tried with simulated ones. Issues are public, so leave out addresses, names and passwords of your network.

## More

- [Manual](docs/manual.md): every screen, and what is sent over the network
- [Building and testing](docs/development.md): options, tests, how the code is laid out, and how a release is made
- [Plan](PLAN.md): what is done and what comes next

## Licence

Copyright 2026 Sumair Ahmed. Netsonde is open source under the [Apache License 2.0](LICENSE): you may use, change and pass it on, also commercially, as long as the licence and the [notice](NOTICE) stay with it. The licences of the libraries in it come with every download, in `Licences.txt`.

Netsonde is an independent project and is not made or endorsed by the Nmap Project. Nmap is a registered trademark of the Nmap Project. Netsonde runs the copy you installed and contains no part of it. The icons are from [Lucide](https://lucide.dev).
