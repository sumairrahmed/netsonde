<p align="center">
  <img src="docs/images/banner.png" alt="Netsonde: see every device on your network, and what changed" width="100%">
</p>

# Netsonde

A native Windows app for [Nmap](https://nmap.org). It finds the devices on your network, shows which ports are open, and points out what changed since the last scan.

It is written in Rust and draws its own window with [GPUI](https://www.gpui.rs). There is no browser engine inside. In our test, a list of 10,000 devices took about 150 MB of memory.

> **Alpha.** Netsonde works, but has only been used on one Windows 11 PC so far. There is no download yet; you can [build it yourself](#build-it).

<p align="center">
  <img src="docs/images/devices.png" alt="The device list, with a chart of changes per scan and the details of one server" width="100%">
</p>

## What it does

- **Fast.** It finds open ports itself, many at a time, and lets Nmap look only at those. In our test, checking 1,000 ports of one PC took 22 seconds instead of 68, with versions included.
- **Shows results at once.** Devices and ports appear while the scan runs, and you can look at another network meanwhile.
- **Finds quiet devices too.** On your own network it asks for hardware addresses, which every device has to answer, even when its firewall ignores Nmap.
- **Tells you what a device is.** Vendor, model, type and system, from the hardware address and from what the device says about itself. Guesses are marked as guesses.
- **Keeps track of changes.** New devices, ports that opened or closed, devices that left. A change stays on the list until you mark it as expected.
- **Keeps networks apart.** Home and office can use the same addresses without their scans being mixed up.
- **Lets you name things.** Give devices names and notes; they follow a device when its address changes.
- **Runs Nmap's scripts safely.** Nine ready checks with answers in plain words, and all other scripts with a warning before the risky ones.
- **Writes reports.** Web page, spreadsheet, Markdown or JSON.
- **Hides nothing.** The exact Nmap command is always on screen, and you can copy it.

<table>
  <tr>
    <td width="50%"><img src="docs/images/changes.png" alt="The list of changes to review"><br><b>Changes</b>: what is new since last time</td>
    <td width="50%"><img src="docs/images/map.png" alt="The map with devices grouped by type"><br><b>Map</b>: an open canvas you can arrange</td>
  </tr>
  <tr>
    <td><img src="docs/images/newscan.png" alt="Setting up a new scan, with the Nmap command beside it"><br><b>New scan</b>: every choice shows in the command</td>
    <td><img src="docs/images/scripts.png" alt="Ready checks with their answers"><br><b>Scripts</b>: checks with plain answers</td>
  </tr>
</table>

The pictures show a made-up office network.

## What you need

- Windows 11, 64-bit. Windows 10 may work but is untested.
- [Nmap](https://nmap.org/download.html), installed separately.

A recent Nmap knows more hardware vendors and services. Administrator rights and Npcap are only needed to recognise operating systems and for half-open scans. Windows then asks, and only Nmap gets the rights. UDP scans are not available yet.

## Install it

There is a setup file and a portable zip, neither of which is available for download yet. `release\build.ps1` makes both. The [manual](docs/manual.md) describes installing, updating and uninstalling, and [Building and testing](docs/development.md) the silent mode for many PCs.

## Build it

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

## More

- [Manual](docs/manual.md): every screen, and what is sent over the network
- [Building and testing](docs/development.md): options, tests, how the code is laid out, and how to make the portable version
- [Plan](PLAN.md): what is done and what comes next

## Licence

Netsonde will be open source. The licence is still being chosen, because it has to fit those of Nmap and GPUI, and will be added before the first release. Until then, all rights are reserved.

Netsonde is an independent project and is not made or endorsed by the Nmap Project. Nmap is a registered trademark of the Nmap Project. Netsonde runs the copy you installed and contains no part of it. The icons are from [Lucide](https://lucide.dev).
